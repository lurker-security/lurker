"""Run a frozen guest reboot case between native worker phases."""

import hashlib
from pathlib import PurePosixPath
import time

from lurker_lab.common.transport.jobs import remote_job
from lurker_lab.common.transport.polling import poll
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.source import private_directory, transfer_file
from lurker_lab.common.transport.ssh import Identity, RemoteError, identify
from lurker_lab.common.transport.guest_reboot import (
    capture, require_reboot_assignment, launch_locked_reboot, observe_new_boot, owner_record, same_machine,
)
from lurker_lab.suites.planning.permissions import require_power_target
from .bundles import load_json
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.common.commands import utc_now
from lurker_lab.suites.campaigns.power_campaign import power_key, power_recipe
from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys
from .abort import notify, stopping
from .progress import record_progress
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


def run_reboot_case(root, transport, host, request, job, checkpoint):
    stage = reboot_stage_name(checkpoint['case_key'])
    local = private_directory(root / 'launch' / host.id / stage)
    result_path = local / 'result.json'
    if result_path.exists():
        return read_json(result_path)
    if power_key(host.id, checkpoint['case_key']):
        from lurker_lab.suites.campaigns.power_observer import observe_power_cut
        result = observe_power_cut(transport, host, request, checkpoint, local)
    else:
        result = execute_worker_reboot(transport, host, request, job, checkpoint, local)
    atomic_json(result_path, result)
    return result


def continue_reboot_case(root, transport, host, envelope, request, state, plan, *, wait):
    terminal = state['result']
    key = terminal['case_key']
    if power_key(host.id, key):
        require_power_target(host)
    else:
        require_reboot_assignment(host)
    if terminal.get('checkpoint_schema') != 2 or host.id not in WORKER_REBOOT_HOSTS:
        raise ValueError('native worker offered an unplanned reboot')
    if plan.get('schema') == 3 and plan['round'].startswith('campaign-'):
        supported = (power_recipe(host.id)['key'],)
    else:
        supported = reboot_scope_keys(host.id)
    if (terminal['host'] != host.id or terminal['round'] != plan['round'] or key not in supported
            or not any(row['key'] == key for row in plan['plan'])):
        raise ValueError('native worker offered an unplanned reboot')
    job, interpreter = envelope['job_root'], envelope['bootstrap']
    native_args = (transport, interpreter, request['tools_path'], request['tools_sha256'])
    stage = reboot_stage_name(key)
    next_job = str(PurePosixPath(job) / stage)
    folder = root / 'launch' / host.id
    local = folder / stage / 'resume.json'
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
        checkpoint_name = stage + '.json'
        received = transport.run(['/bin/cat', str(PurePosixPath(job) / checkpoint_name)]).stdout
        stamp = hashlib.sha256(received).hexdigest()
        checkpoint = load_json(received)
        if (stamp != terminal['checkpoint_sha256'] or checkpoint['plan_sha256'] != request['plan_sha256']
                or checkpoint['case_key'] != key or checkpoint['token'] != request['token']
                or 'before' not in checkpoint):
            raise ValueError('guest reboot request differs from its native checkpoint')
        result = run_reboot_case(root, transport, host, request, job, checkpoint)
        changed = identify(transport)
        expected = result['boot']['after'] if 'boot' in result else checkpoint['before']
        if changed.record() != expected:
            raise ValueError('guest reboot continuation has a different native identity')
        if package and result['status'] == 'KERNEL_CHANGED':
            return dict(status='kernel-changed', after=expected, case_key=key,
                        checkpoint_sha256=stamp, lock_retained=True)
        resume = {'checkpoint_sha256': stamp, 'result': result, 'case_key': key}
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
