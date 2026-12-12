"""Run the frozen FreeBSD reboot case between the two native worker phases."""

import hashlib
from pathlib import Path, PurePosixPath
import secrets
import time

from lurker_lab.common.jobs import remote_job
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.common.source import private_directory, transfer_file
from lurker_lab.common.ssh import Identity, RemoteTimeout, identify
from lurker_lab.environment.guest_reboot import capture, owner_record, require_reboot_assignment
from .bundles import load_json, regular_bytes
from .commands import utc_now
from .freebsd_shutdown import FIXTURE_ROOT, NativeShutdown, V10_KEY, exercise, reboot_and_observe, verify_shutdown
from .schema import timestamp


def execute_reboot_case(root, transport, host, request, job, checkpoint, local):
    before = Identity(**request['identity'])
    lock = HostLock(transport, before, request['token'], request['round'])
    owner = owner_record(before, request['token'], request['round'])
    work = Path(job) / 'coordinator-reboot'
    selected = checkpoint['request']
    target = Path(selected['target'])
    prefix = hashlib.sha256(V10_KEY.encode()).hexdigest()
    if (not target.is_relative_to(FIXTURE_ROOT) or target == FIXTURE_ROOT or '..' in target.parts
            or PurePosixPath(selected['payloads']) != PurePosixPath(job) / 'cases' / prefix / 'storage-inputs'):
        raise ValueError('FreeBSD reboot checkpoint names an unexpected fixture')
    native = NativeShutdown(transport, before, local, work, lock, owner, target,
                            selected['cli_sha256'], case_id='V10')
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
    return result | {'status': 'PASS'}


def run_reboot_case(root, transport, host, request, job, checkpoint):
    local = private_directory(root / 'launch' / host.id / 'reboot')
    result_path = local / 'result.json'
    if result_path.exists():
        return read_json(result_path)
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
    require_reboot_assignment(host)
    terminal = state['result']
    if (host.id != 'freebsd' or terminal['host'] != host.id or terminal['round'] != plan['round']
            or terminal['case_key'] != V10_KEY or not any(row['key'] == V10_KEY for row in plan['plan'])):
        raise ValueError('native worker offered an unplanned reboot')
    job, interpreter = envelope['job_root'], envelope['bootstrap']
    native_args = (transport, interpreter, request['tools_path'], request['tools_sha256'])
    second = str(PurePosixPath(job) / 'after-reboot')
    observed = remote_job(*native_args, 'observe', second)
    if observed['status'] == 'absent':
        if not wait:
            return state
        received = transport.run(['/bin/cat', str(PurePosixPath(job) / 'reboot-checkpoint.json')]).stdout
        stamp = hashlib.sha256(received).hexdigest()
        checkpoint = load_json(received)
        if (stamp != terminal['checkpoint_sha256'] or checkpoint['plan_sha256'] != request['plan_sha256']
                or checkpoint['case_key'] != V10_KEY or checkpoint['token'] != request['token']):
            raise ValueError('FreeBSD reboot request differs from its native checkpoint')
        result = run_reboot_case(root, transport, host, request, job, checkpoint)
        changed = identify(transport)
        expected = result['boot']['after'] if 'boot' in result else request['identity']
        if changed.record() != expected:
            raise ValueError('FreeBSD reboot continuation has a different native identity')
        local = root / 'launch' / host.id / 'reboot-resume.json'
        packet = request | {'resume': {'checkpoint_sha256': stamp, 'result': result}}
        if local.exists():
            if read_json(local) != packet:
                raise ValueError('FreeBSD reboot continuation request changed')
        else:
            atomic_json(local, packet)
        remote = transfer_file(transport, interpreter, local, host.resolved_roots(changed.home)['work_root'])
        observed = remote_job(*native_args, 'launch', second, remote, hashlib.sha256(local.read_bytes()).hexdigest(),
                              'lurker_lab.suites.worker')
    while wait and observed['status'] in {'running', 'process-check-pending', 'ssh-observation-pending'}:
        if utc_now() >= timestamp(plan['deadline']):
            break
        time.sleep(2)
        try:
            observed = remote_job(*native_args, 'observe', second)
        except RemoteTimeout:
            observed = {'status': 'ssh-observation-pending', 'lock_retained': True}
    return observed
