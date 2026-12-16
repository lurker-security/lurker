"""Run a FreeBSD shutdown case across SSH and an ordinary reboot of the assigned guest."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import secrets
import uuid
from zipfile import ZipFile

from lurker_lab.common.layout import prepare_layout, qa_base
from lurker_lab.common.inventory import remote_path
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, sha256_file
from lurker_lab.common.source import package_tools, private_directory, transfer_file
from lurker_lab.common.transport.ssh import Identity, RemoteError, SSH, identify
from lurker_lab.common.version import tools_identity
from lurker_lab.common.interpreter import resolve
from lurker_lab.common.transport.guest_reboot import (
    capture, confirm_locked_handoff, launch_locked_reboot, observe_new_boot, owner_record,
    require_reboot_assignment, same_machine,
)
from lurker_lab.suites.bundles import load_json, regular_bytes
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.fixtures import qualification_fixtures
from lurker_lab.suites.qa_planner import qa_tools
from .freebsd_shutdown_payload import FIXTURE_ROOT, SHUTDOWN_CASES
from lurker_lab.suites.storage.payload_spec import payload_expectations
from lurker_lab.suites.schema import digest


COHORT = 'lurker_lab/_assets/freebsd-platform/test-freebsd-shutdown-cohort.py'
V10_KEY = 'freebsd/V10/geli/ufs2/inner/file/mixed/cli/passphrase/aes/default'
SELECT_PYTHON = '''import os,re
from pathlib import Path
paths = []
for path in Path('/usr/local/bin').glob('python3.*'):
    match = re.fullmatch(r'python3\\.([0-9]{1,3})', path.name)
    if match is None or int(match[1]) < 11 or path.resolve(strict=True) != path:
        continue
    if (not path.is_file() or not os.access(path, os.X_OK)
            or any(p.lstat().st_uid != 0 or p.lstat().st_mode & 0o022 for p in (path, *path.parents))):
        continue
    paths.append((int(match[1]), path))
if not paths: raise SystemExit('Native administrator Python is unavailable')
print(max(paths)[1])
'''
NATIVE_MODULE = '''import hashlib,runpy,sys
from pathlib import Path
archive,expected,module=sys.argv[1:4]
with Path(archive).open('rb') as stream:
    if hashlib.file_digest(stream,'sha256').hexdigest()!=expected:
        raise SystemExit('The FreeBSD shutdown tool archive digest changed')
sys.path.insert(0,archive)
sys.argv=[module,*sys.argv[4:]]
runpy.run_module(module,run_name='__main__')
'''
STAGE_PAYLOAD = '''import json,sys
from pathlib import Path
destination=Path(sys.argv[1]);destination.mkdir(mode=0o700)
for name,source in json.load(sys.stdin).items():
    if name not in ('bitcoin.pdf','ethereum.pdf','transformer.pdf','page.txt'):
        raise ValueError('unexpected FreeBSD shutdown payload name')
    with (destination/name).open('xb') as target:
        target.write(Path(source).read_bytes())
'''


class NativeShutdown:
    def __init__(self, ssh, identity, local, work, lock, owner, target, candidate, *, case_id='F06'):
        self.ssh, self.identity, self.local, self.work = ssh, identity, local, work
        self.lock, self.owner, self.target, self.candidate = lock, owner, target, candidate
        self.case_id = case_id
        _, self.mount_filesystem = SHUTDOWN_CASES[case_id]
        self.python = resolve(ssh)['python']
        if not self.python:
            raise ValueError('FreeBSD login Python is unavailable')
        self.admin = ssh.python(self.python, SELECT_PYTHON).stdout.decode().strip()
        if re.fullmatch(r'/usr/local/bin/python3\.[0-9]{1,3}', self.admin) is None:
            raise ValueError('Protected FreeBSD administrator Python is unavailable')
        self.account = ssh.run(['/usr/bin/id', '-un']).stdout.decode().strip()
        if re.fullmatch(r'[A-Za-z0-9_.][A-Za-z0-9_.-]*', self.account) is None:
            raise ValueError('The FreeBSD SSH account name is unavailable')

    def use_archive(self, layers):
        self.archive_sha256 = sha256_file(layers)
        self.archive = self.work / (self.archive_sha256 + '.zip')
        self.payloads = self.work / 'payload'
        with ZipFile(layers) as archive:
            self.cohort_source = archive.read(COHORT)

    def stage(self, layers, paths):
        self.use_archive(layers)
        if transfer_file(self.ssh, self.python, layers, self.work) != str(self.archive):
            raise ValueError('The transferred FreeBSD shutdown archive has an unexpected path')
        payloads = {path.name: transfer_file(self.ssh, self.python, path, self.work) for path in paths}
        self.ssh.python(self.python, STAGE_PAYLOAD, [self.payloads], data=json_bytes(payloads))

    def check_owner(self):
        if self.lock.inspect() != self.owner:
            raise ValueError('The FreeBSD shutdown case lost its original machine lock')

    def record(self, label, argv, data=None, *, timeout=700):
        self.check_owner()
        result = self.ssh.run(argv, data=data, timeout=timeout, check=False)
        atomic_bytes(self.local / (label + '.stdout'), result.stdout)
        atomic_bytes(self.local / (label + '.stderr'), result.stderr)
        if result.returncode != 0 or not 0 < len(result.stdout) <= 1024**2:
            message = result.stderr.decode('utf-8', errors='replace')[:600].strip()
            raise ValueError(f'FreeBSD shutdown step {label} returned exit {result.returncode}. {message}'.strip())
        return load_json(result.stdout)

    def cohort(self, label, *mode, input_record=None):
        argv = [self.identity.sudo, '-n', '--', self.admin, '-I', '-S', '-B', '-c', self.cohort_source.decode(),
                '--account', self.account, '--mountpoint', self.target, '--mount-filesystem', self.mount_filesystem]
        if mode:
            argv += ['--source', self.target.with_name('vault.img'), *mode]
        return self.record(label, argv, None if input_record is None else json_bytes(input_record))

    def module(self, label, name, *args, data=None):
        return self.record(label, [self.python, '-I', '-S', '-B', '-c', NATIVE_MODULE,
                                   self.archive, self.archive_sha256, 'lurker_lab.suites.freebsd.' + name, *args], data)

    def cli(self, label, action, secret=None):
        return self.module(label, 'freebsd_shutdown_cli', action, '--mountpoint', self.target,
                           '--case', self.case_id,
                           '--work', self.work / (label + '-work'), '--tools', self.archive,
                           '--tools-sha256', self.archive_sha256, '--cli-sha256', self.candidate,
                           '--sudo', self.identity.sudo, data=secret)

    def payload(self, phase, before=None):
        receipt = self.cohort(phase + '-mount', '--observe-mount')
        if receipt['guest']['cli_sha256'] != self.candidate:
            raise ValueError('The installed FreeBSD CLI changed during the payload phase')
        options = []
        if before is not None:
            record = self.local / 'append-result.json'
            atomic_json(record, before)
            remote = transfer_file(self.ssh, self.python, record, self.work)
            options = ['--before', remote]
        return self.module(phase, 'freebsd_shutdown_payload', phase, '--inputs', self.payloads,
                           '--case', self.case_id, '--work', self.work / (phase + '-work'), *options, data=json_bytes(receipt))


def exercise(case, reboot, secret, shutdown_reserve):
    case.cli('create', 'create', secret)
    case.cli('open-write', 'mount', secret)
    case.payload('write')
    case.cli('close-write', 'unmount')
    case.cohort('write-released', '--closed')
    case.cli('open-append', 'mount', secret)
    appended = case.payload('append')
    measured = case.cohort('measure', '--measure')
    case.cli('open-reboot', 'mount', secret)
    ready = case.cohort('ready', '--rehearsal', '-', input_record=measured)
    if ready['guest']['cli_sha256'] != case.candidate or ready['watchdog_remaining_ms'] < shutdown_reserve * 1000:
        raise ValueError('The installed CLI changed or the FreeBSD shutdown watchdog has insufficient remaining time')
    return verify_shutdown(case, secret, ready, appended, reboot(ready, appended))


def verify_shutdown(case, secret, ready, appended, boot):
    reopened = case.cohort('after-reboot', '--after-reboot', '-', input_record=ready)
    case.cli('open-verify', 'mount', secret)
    verified = case.payload('verify', appended)
    case.cli('close-verify', 'unmount')
    closed = case.cohort('verify-released', '--closed')
    if verified['files'] != appended['files'] or verified['files'] != payload_expectations('verify'):
        raise ValueError('The five FreeBSD shutdown payload hashes differ after reboot')
    retired = case.cohort('retire', '--retire', '-', input_record=closed)
    if retired['status'] != 'retired':
        raise ValueError('The original FreeBSD shutdown fixture was not retired')
    return {'boot': boot, 'reopened': reopened, 'files': verified['files'], 'cleanup': 'clean'}


def reboot_and_observe(native, host, original_probe, *, launch, handoff):
    expected_owner = native.owner
    before, guard, ssh = native.identity, native.lock, native.ssh
    try:
        state = launch_locked_reboot(ssh, host, before, guard, expected_owner, original_probe,
                                     str(native.work / 'reboot'), launch=launch, handoff=handoff)
    except RemoteError as error:
        # SSH can close before the coordinator receives the result of a native launch.
        if not launch:
            raise
        state = {'status': 'unobserved', 'error': str(error)}
    atomic_json(native.local / ('reboot-request.json' if launch else 'reboot-observed.json'), state)
    if state['status'] == 'terminal' and state['exit'] != 0:
        raise ValueError('FreeBSD refused the normal reboot request')
    if not launch and state['status'] not in {'running', 'stopped', 'terminal'}:
        raise ValueError('The original FreeBSD reboot launch could not be verified. Retain the operation.')
    verified = observe_new_boot(ssh, before, before.release, guard, expected_owner, timeout=300)
    atomic_json(native.local / 'boot.json', verified)
    if verified['status'] != 'verified':
        raise ValueError(verified['reason'])
    if handoff:
        after = Identity(**verified['after'])
        confirm_locked_handoff(ssh, host, before, guard, expected_owner, after)
        atomic_json(native.local / 'reboot-handoff.json',
                    {'schema': 1, 'previous_boot': before.boot, 'boot': after.boot, 'release': after.release})
    return verified


def complete_shutdown(local, guard, owner, result):
    (local / 'credential').unlink(missing_ok=True)
    observed = guard.inspect()
    if observed == owner:
        guard.release()
    if guard.inspect() is not None:
        raise ValueError('The FreeBSD shutdown lock did not return to its original absent state')
    result = result | {'lock_retained': False}
    atomic_json(local / 'result.json', result)
    return result


def resume_shutdown(site, operation):
    host, = site.selected('freebsd')
    require_reboot_assignment(host)
    if re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}', operation) is None:
        raise ValueError('Give the original FreeBSD shutdown operation ID')
    local = qa_base(site) / 'freebsd-shutdown' / operation
    manifest_bytes = regular_bytes(local, 'manifest.json')
    manifest = load_json(manifest_bytes)
    if manifest['operation'] != operation:
        raise ValueError('The FreeBSD shutdown request differs from the original run')
    with collection_lock(local):
        return _resume_shutdown(host, local, manifest, hashlib.sha256(manifest_bytes).hexdigest())


def _resume_shutdown(host, local, manifest, manifest_sha):
    checkpoint = load_json(regular_bytes(local, 'reboot-checkpoint.json'))
    owner = load_json(regular_bytes(local, 'owner.json'))
    before = Identity(**manifest['before'])
    operation = manifest['operation']
    if (checkpoint['manifest_sha256'] != manifest_sha or
            owner != owner_record(before, owner['token'], operation)):
        raise ValueError('The FreeBSD shutdown checkpoint differs from its original owner')
    ssh = SSH(host)
    current = identify(ssh)
    if not same_machine(before, current):
        raise ValueError('The assigned FreeBSD guest differs from the original reboot target')
    guard = HostLock(ssh, before, owner['token'], operation)
    case_id = manifest.get('case', 'F06')
    verified_path = local / 'verified.json'
    if verified_path.exists():
        result = load_json(regular_bytes(local, verified_path.name))
        if (result['operation'] != operation or result['boot']['after'] != current.record()
                or result['status'] != 'PASS' or result['cleanup'] != 'clean'):
            raise ValueError('The completed FreeBSD readback differs from the original verified boot')
        return complete_shutdown(local, guard, owner, result)
    if (local / 'readback-started.json').exists():
        raise ValueError('FreeBSD readback already started. Keep its evidence and reconcile the original fixture.')
    if guard.inspect() != owner:
        raise ValueError('The FreeBSD shutdown lock no longer belongs to the original run')
    archive = local / 'tools.zip'
    if hashlib.sha256(regular_bytes(local, archive.name)).hexdigest() != manifest['tools_sha256']:
        raise ValueError('The original FreeBSD shutdown tool archive changed')
    # Older checkpoints recorded only a site digest, without the remote work root.
    root = manifest['work_root'] if 'work_root' in manifest else host.resolved_roots(before.home)['work_root']
    work = Path(remote_path(root, 'work_root', allow_home=False)) / 'freebsd-shutdown' / operation
    native = NativeShutdown(ssh, before, local, work, guard, owner, Path(manifest['mountpoint']),
                            manifest['cli_sha256'], case_id=case_id)
    native.use_archive(archive)
    secret = regular_bytes(local, 'credential')
    if not 0 < len(secret) <= 64:
        raise ValueError('The original private FreeBSD shutdown credential is unavailable')
    boot = reboot_and_observe(native, host, checkpoint['native_probe'], launch=False,
                              handoff=manifest.get('reboot_handoff', False))
    atomic_json(local / 'readback-started.json', boot)
    result = {'schema': 1, 'case': case_id, 'operation': operation, 'status': 'PASS', 'lock_retained': True}
    if case_id == 'V10':
        result['key'] = V10_KEY
    result.update(verify_shutdown(native, secret, checkpoint['ready'], checkpoint['append'], boot))
    atomic_json(verified_path, result)
    return complete_shutdown(local, guard, owner, result)


def run_shutdown(site, target, candidate, product_commit, shutdown_reserve, *, case_id='F06'):
    if case_id not in SHUTDOWN_CASES:
        raise ValueError('Select the F06 or V10 FreeBSD shutdown case')
    host, = site.selected('freebsd')
    require_reboot_assignment(host)
    if (not target.is_relative_to(FIXTURE_ROOT) or target == FIXTURE_ROOT or '..' in target.parts
            or target.name == 'vault.img' or any(ord(char) < 32 for char in str(target))):
        raise ValueError('Use the assigned mountpoint in the FreeBSD shutdown fixture directory')
    digest(candidate)
    if re.fullmatch(r'[a-f0-9]{40}', product_commit) is None:
        raise ValueError('Give the exact product commit for the verified installed CLI')
    if type(shutdown_reserve) is not int or shutdown_reserve < 0:
        raise ValueError('Give the required time for other shutdown services in seconds')
    operation = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    prepare_layout(getattr(site, "roots", {}))
    local = private_directory(qa_base(site) / 'freebsd-shutdown' / operation)
    print('freebsd_shutdown=' + str(local), flush=True)
    with collection_lock(local):
        return _run_shutdown(host, target, candidate, product_commit, shutdown_reserve, case_id, operation, local)


def _run_shutdown(host, target, candidate, product_commit, shutdown_reserve, case_id, operation, local):
    result = {'schema': 1, 'case': case_id, 'operation': operation, 'status': 'BLOCKED',
              'cleanup': 'not-started', 'lock_retained': False}
    if case_id == 'V10':
        result['key'] = V10_KEY
    guard, owner, started = None, None, False
    try:
        identity = qa_tools(tools_identity("qa"))
        archive = local / 'tools.zip'
        package_tools(archive, identity)
        lock, payloads = qualification_fixtures()
        if not all(item['available'] for item in lock['payloads'].values()):
            raise ValueError(f'{case_id} requires all four verified storage inputs')
        inputs = private_directory(local / 'inputs')
        for name, item in lock['payloads'].items():
            atomic_bytes(inputs / name, payloads[item['path']])
        ssh = SSH(host)
        before = identify(ssh)
        roots = host.resolved_roots(before.home)
        work_root = roots.get('test_root', roots['work_root'])
        work = Path(work_root) / 'freebsd-shutdown' / operation
        token = uuid.uuid4().hex
        guard = HostLock(ssh, before, token, operation)
        owner = owner_record(before, token, operation)
        manifest = {'schema': 1, 'operation': operation, 'work_root': work_root, 'before': before.record(),
                    'tools_commit': identity['commit'], 'tools_sha256': sha256_file(archive), 'cli_sha256': candidate,
                    'product_commit': product_commit, 'mountpoint': str(target), 'fixture_lock': lock,
                    'watchdog_reserve_seconds': shutdown_reserve, 'reboot_handoff': True}
        if case_id == 'V10':
            manifest.update(case=case_id, key=V10_KEY, inner_filesystem=SHUTDOWN_CASES[case_id][0])
        atomic_json(local / 'manifest.json', manifest)
        atomic_json(local / 'owner.json', owner)
        result['lock_retained'] = True
        if guard.acquire() != owner:
            raise ValueError('The original FreeBSD shutdown machine owner differs from the request')
        native = NativeShutdown(ssh, before, local, work, guard, owner, target, candidate, case_id=case_id)
        native.stage(archive, sorted(inputs.iterdir()))
        preflight = native.cohort('preflight')
        if preflight['status'] != 'configured' or preflight['watchdog_seconds'] <= shutdown_reserve:
            raise ValueError('The documented FreeBSD watchdog cannot cover the required shutdown reserve')
        original_probe = capture(ssh, host, before)

        def reboot(ready, appended):
            atomic_json(local / 'reboot-checkpoint.json', {'manifest_sha256': sha256_file(local / 'manifest.json'),
                        'native_probe': original_probe, 'ready': ready, 'append': appended})
            verified = reboot_and_observe(native, host, original_probe, launch=True, handoff=True)
            atomic_json(local / 'readback-started.json', verified)
            return verified

        secret = secrets.token_urlsafe(32).encode('ascii')
        atomic_bytes(local / 'credential', secret)
        started = True
        result.update(exercise(native, reboot, secret, shutdown_reserve))
        result['status'] = 'PASS'
        atomic_json(local / 'verified.json', result)
        return complete_shutdown(local, guard, owner, result)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as error:
        result['reason'] = str(error)
        if started:
            result.update(status='FAIL', cleanup='retained')
    if guard is not None and not started:
        try:
            observed = guard.inspect()
            if observed == owner:
                guard.release()
                if guard.inspect() == owner:
                    raise ValueError('The original FreeBSD shutdown lock is still active')
            result['lock_retained'] = False
        except (OSError, ValueError, RuntimeError) as error:
            result.update(status='FAIL', cleanup='retained', lock_release_error=str(error))
    atomic_json(local / 'result.json', result)
    return result
