"""Run a frozen guest reboot case between native worker phases."""

import hashlib
from pathlib import Path, PurePosixPath
import secrets
import time

from lurker_lab.common.transport.jobs import remote_job
from lurker_lab.common.transport.polling import poll
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.common.source import private_directory, transfer_file
from lurker_lab.common.transport.ssh import Identity, RemoteError, identify
from lurker_lab.common.transport.guest_reboot import (
    capture, require_reboot_assignment, launch_locked_reboot, observe_new_boot, owner_record, same_machine,
)
from lurker_lab.suites.planning.permissions import require_power_target
from .bundles import load_json, regular_bytes
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.common.commands import utc_now
from lurker_lab.suites.freebsd.freebsd_reboot_case import REBOOT_KEYS
from lurker_lab.suites.freebsd.freebsd_shutdown import FIXTURE_ROOT, NativeShutdown, exercise, reboot_and_observe, verify_shutdown
from lurker_lab.suites.campaigns.power_campaign import power_key, power_recipe
from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys
from .abort import notify, stopping
from .progress import record_progress
from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS
from .schema import timestamp


WORKER_REBOOT_HOSTS = LINUX | {'netbsd', 'openbsd', 'dragonflybsd', 'freebsd'}


def reboot_stage_name(key):
    return 'reboot-' + hashlib.sha256(key.encode()).hexdigest()


def execute_worker_reboot(transport, host, request, job, checkpoint, local):
    original = Identity(**request['identity'])
    before = Identity(**checkpoint['before'])
    if (before.system not in {'Linux', 'NetBSD', 'OpenBSD', 'DragonFly', 'FreeBSD'}
            or not same_machine(original, before) or before.release != original.release):
        raise ValueError('Reboot checkpoint differs from its assigned host and kernel')
    lock = HostLock(transport, original, request['token'], request['round'])
    owner = owner_record(original, request['token'], request['round'])
    work = str(PurePosixPath(job) / (reboot_stage_name(checkpoint['case_key']) + '-native'))
    intent = local / 'boot-intent.json'
    launch = not intent.exists()
    if launch:
        probe = capture(transport, host, before)
        atomic_json(intent, {'probe': probe})
    else:
        probe = read_json(intent)['probe']
    try:
        observed = launch_locked_reboot(transport, host, before, lock, owner, probe, work,
                                        launch=launch, handoff=True)
    except RemoteError as error:
        if not launch:
            raise
        # The normal reboot can close SSH before the native launch reply arrives.
        observed = {'status': 'unobserved', 'reason': str(error)}
    atomic_json(local / ('reboot-request.json' if launch else 'reboot-observed.json'), observed)
    if observed['status'] == 'terminal' and observed['exit'] != 0:
        raise ValueError('the assigned guest rejected its normal reboot')
    if not launch and observed['status'] not in {'running', 'stopped', 'terminal'}:
        raise ValueError('the original reboot request is uncertain; retain the fixture and lock')
    boot = observe_new_boot(transport, before, before.release, lock, owner, timeout=300)
    atomic_json(local / 'boot.json', boot)
    if boot['status'] != 'verified':
        after = boot.get('after')
        if after and after['release'] != before.release:
            return {'status': 'KERNEL_CHANGED', 'boot': boot}
        raise ValueError(boot['reason'])
    return {'status': 'PASS', 'boot': boot}


def execute_reboot_case(root, transport, host, request, job, checkpoint, local):
    original = Identity(**request['identity'])
    before = Identity(**checkpoint.get('before', request['identity']))
    lock = HostLock(transport, original, request['token'], request['round'])
    owner = owner_record(original, request['token'], request['round'])
    key = checkpoint['case_key']
    prefix = hashlib.sha256(key.encode()).hexdigest()
    case_work = Path(job) / 'cases' / prefix
    work = case_work / 'coordinator-reboot' if 'before' in checkpoint else Path(job) / 'coordinator-reboot'
    selected = checkpoint['request']
    target = Path(selected['target'])
    if (not target.is_relative_to(FIXTURE_ROOT) or target == FIXTURE_ROOT or '..' in target.parts
            or PurePosixPath(selected['payloads']) != PurePosixPath(job) / 'cases' / prefix / 'storage-inputs'):
        raise ValueError('FreeBSD reboot checkpoint names an unexpected fixture')
    native = NativeShutdown(transport, before, local, work, lock, owner, target,
                            selected['cli_sha256'], case_id=key.split('/')[1])
    native.use_archive(root / 'tools.zip')
    if native.archive_sha256 != request['tools_sha256']:
        raise ValueError('FreeBSD reboot archive differs from the frozen suite')
    native.archive = request['tools_path']
    native.payloads = selected['payloads']

    def boot(probe, *, launch):
        verified = reboot_and_observe(native, host, probe, launch=launch, handoff=True)
        atomic_json(local / 'readback-started.json', verified)
        return verified

    if (local / 'readback-started.json').exists():
        raise ValueError('FreeBSD reboot readback already started. Reconcile the original fixture.')
    saved = local / 'boot-intent.json'
    if saved.exists():
        intent = read_json(saved)
        secret = regular_bytes(local, 'credential')
        verified = boot(intent['probe'], launch=False)
        result = verify_shutdown(native, secret, intent['ready'], intent['append'], verified)
    else:
        if (local / 'case-started.json').exists():
            raise ValueError('FreeBSD reboot fixture operations already started. Reconcile the original fixture.')
        if identify(transport) != before or lock.inspect() != owner:
            raise ValueError('FreeBSD reboot case lost its original native boot or lock')
        transport.run(['/bin/mkdir', '-m', '700', work])
        preflight = native.cohort('preflight')
        reserve = 45
        if preflight['status'] != 'configured' or preflight['watchdog_seconds'] <= reserve:
            return {'status': 'BLOCKED', 'cleanup': 'clean', 'reason': 'freebsd-shutdown-watchdog'}
        original_probe = capture(transport, host, before)
        secret = secrets.token_urlsafe(32).encode('ascii')
        atomic_bytes(local / 'credential', secret)
        atomic_json(local / 'case-started.json', {'round': request['round']})

        def request_reboot(ready, appended):
            atomic_json(saved, {'probe': original_probe, 'ready': ready, 'append': appended})
            return boot(original_probe, launch=True)

        result = exercise(native, request_reboot, secret, reserve)
    return result | {'status': 'PASS', 'shutdown_ready': read_json(saved)['ready']}


def run_reboot_case(root, transport, host, request, job, checkpoint):
    stage = reboot_stage_name(checkpoint['case_key']) if 'before' in checkpoint else 'reboot'
    local = private_directory(root / 'launch' / host.id / stage)
    result_path = local / 'result.json'
    if result_path.exists():
        return read_json(result_path)
    if power_key(host.id, checkpoint['case_key']):
        from lurker_lab.suites.campaigns.power_observer import observe_power_cut
        result = observe_power_cut(transport, host, request, checkpoint, local)
        atomic_json(result_path, result)
        return result
    if host.id in WORKER_REBOOT_HOSTS and checkpoint['case_key'] not in REBOOT_KEYS.values():
        result = execute_worker_reboot(transport, host, request, job, checkpoint, local)
        atomic_json(result_path, result)
        return result
    try:
        result = execute_reboot_case(root, transport, host, request, job, checkpoint, local)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        if (local / 'readback-started.json').exists():
            result = {'status': 'FAIL', 'cleanup': 'retained', 'reason': str(error),
                      'boot': read_json(local / 'readback-started.json')}
        elif (local / 'boot-intent.json').exists():
            raise
        elif (local / 'case-started.json').exists():
            result = {'status': 'FAIL', 'cleanup': 'retained', 'reason': str(error)}
        else:
            result = {'status': 'BLOCKED', 'cleanup': 'clean', 'reason': 'freebsd-shutdown-preflight',
                      'problem': str(error)}
    atomic_json(result_path, result)
    if result['cleanup'] == 'clean':
        (local / 'credential').unlink(missing_ok=True)
    return result


def continue_reboot_case(root, transport, host, envelope, request, state, plan, *, wait):
    terminal = state['result']
    key = terminal['case_key']
    if power_key(host.id, key):
        require_power_target(host)
    else:
        require_reboot_assignment(host)
    per_case = terminal.get('checkpoint_schema') == 2
    supported = ()
    if per_case and host.id in WORKER_REBOOT_HOSTS:
        supported = reboot_scope_keys(host.id)
    if host.id == 'freebsd':
        supported = (*supported, *REBOOT_KEYS.values())
    if per_case and host.id == 'netbsd':
        supported = (*supported, PLATFORM_REBOOT_KEYS[host.id])
    if per_case and plan.get('schema') == 3 and plan['round'].startswith('campaign-') and host.id in WORKER_REBOOT_HOSTS:
        supported = (power_recipe(host.id)['key'],)
    if (terminal['host'] != host.id or terminal['round'] != plan['round'] or key not in supported
            or not any(row['key'] == key for row in plan['plan'])):
        raise ValueError('native worker offered an unplanned reboot')
    job, interpreter = envelope['job_root'], envelope['bootstrap']
    native_args = (transport, interpreter, request['tools_path'], request['tools_sha256'])
    stage = reboot_stage_name(key) if per_case else 'after-reboot'
    next_job = str(PurePosixPath(job) / stage)
    folder = root / 'launch' / host.id
    local = folder / stage / 'resume.json' if per_case else folder / 'reboot-resume.json'
    intent = local.with_suffix('.launch.json')
    package = plan.get('schema') == 3

    def observe(**options):
        if package:
            if not intent.exists():
                return {'status': 'absent'}
            digest = hashlib.sha256(local.read_bytes()).hexdigest()
            if read_json(intent) != {'request_sha256': digest}:
                raise ValueError('reboot continuation request changed')
            return remote_job(*native_args, 'observe-claim', next_job, digest, 'lurker_lab.suites.worker', **options)
        return remote_job(*native_args, 'observe', next_job, **options)

    def resolve_phase(first):
        if not wait:
            result = first()
            record_progress(result, plan, host.id, folder)
            return result
        end = time.monotonic() + (timestamp(plan['deadline']) - utc_now()).total_seconds()
        initial = [first]

        def attempt():
            if stopping(folder.parent, plan):
                notify(transport, request, envelope, folder)
            result = initial.pop()() if initial else observe(timeout=min(30, max(0, end - time.monotonic())))
            record_progress(result, plan, host.id, folder)
            if package and result['status'] == 'absent' and intent.exists():
                raise ValueError('unconfirmed reboot continuation, refusing a second launch')
            return result['status'] not in {'running', 'process-check-pending', 'ssh-observation-pending'}, result

        return poll(attempt, end, now=time.monotonic, sleep=time.sleep)

    observed = resolve_phase(observe)
    if observed['status'] == 'absent':
        if not wait or utc_now() >= timestamp(plan['deadline']):
            return state
        checkpoint_name = stage + '.json' if per_case else 'reboot-checkpoint.json'
        received = transport.run(['/bin/cat', str(PurePosixPath(job) / checkpoint_name)]).stdout
        stamp = hashlib.sha256(received).hexdigest()
        checkpoint = load_json(received)
        if (stamp != terminal['checkpoint_sha256'] or checkpoint['plan_sha256'] != request['plan_sha256']
                or checkpoint['case_key'] != key or checkpoint['token'] != request['token']
                or per_case != ('before' in checkpoint)):
            raise ValueError('guest reboot request differs from its native checkpoint')
        result = run_reboot_case(root, transport, host, request, job, checkpoint)
        changed = identify(transport)
        expected = result['boot']['after'] if 'boot' in result else checkpoint.get('before', request['identity'])
        if changed.record() != expected:
            raise ValueError('guest reboot continuation has a different native identity')
        if package and result['status'] == 'KERNEL_CHANGED':
            return dict(status='kernel-changed', after=expected, case_key=key,
                        checkpoint_sha256=stamp, lock_retained=True)
        resume = {'checkpoint_sha256': stamp, 'result': result}
        if per_case:
            resume['case_key'] = key
        packet = request | {'resume': resume}
        if local.exists():
            if read_json(local) != packet:
                raise ValueError('guest reboot continuation request changed')
        else:
            atomic_json(local, packet)
        remote = transfer_file(transport, interpreter, local, str(PurePosixPath(host.resolved_roots(changed.home)['work_root']) / plan['round']))
        digest = hashlib.sha256(local.read_bytes()).hexdigest()
        if package:
            atomic_json(intent, {'request_sha256': digest})
        observed = resolve_phase(lambda: remote_job(*native_args, 'launch', next_job, remote, digest,
                                                    'lurker_lab.suites.worker'))
    return observed
