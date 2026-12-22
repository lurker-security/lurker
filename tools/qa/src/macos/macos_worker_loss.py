"""R03 on a disposable APFS backing and the installed Mac directory engines."""

import hashlib
import os
from pathlib import Path
import signal
import subprocess
import time

from lurker_lab.common.transport.local import LocalTransport
from lurker_lab.common.lock import HostLock
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import bounded_regular_file
from lurker_lab.suites.bsd.bsd_worker_loss import bound_worker_session, private_session_record
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.directories.directory_preferences import case_sessions, directory_runtime
from lurker_lab.suites.packages.installed import installed_under_lock
from .macos_directory_storage import MacDirectoryStorage, OPERATION
from .macos_guardian_evidence import mount_record
from .macos_image_case import admit_image_case
from .macos_preferences import macos_preferences_recipe
from .macos_storage_workload import PHASES, verify_macos_storage_workload
from .macos_worker_identity import DarwinProcesses, installed_paths, worker_tokens
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.payload_spec import storage_sources


def macos_worker_loss_recipe(backend):
    base = macos_preferences_recipe(backend)
    checks = [assertion(name) for name in ('installed-artifact-match', 'pinned-inputs-match', 'native-inventory-readable',
                                           'plain-apfs-image-admitted', 'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified')))
        checks.extend(assertion(phase + '-payload-' + action) for action in payload_actions(phase))
        checks.append(assertion(phase + '-volume-before-close'))
        if phase == 'write':
            checks.extend(assertion(name) for name in ('fault-target-exited', 'fault-close-reported', 'fault-session-removed'))
        else:
            checks.extend((assertion(phase + '-close-exit', 0), assertion(phase + '-detached')))
    checks.extend(assertion(name) for name in ('apfs-backing-retired', 'installed-source-unchanged', 'cleanup-complete'))
    return base | {'id': 'R03', 'key': base['key'].replace('/R02/', '/R03/'), 'operation': OPERATION,
                   'parameters': base['parameters'] | {'inputs': storage_sources()}, 'assertions': checks}


class WorkerUnavailable(Exception):
    """Defer the prerequisite block until the normal private fixture cleanup."""


def identity_of(metadata):
    return {field: metadata[field] for field in ('device', 'inode')}


def wait_until(predicate, timeout=20):
    end = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= end:
            return False
        time.sleep(0.05)
    return True


class MacWorkerLoss(MacDirectoryStorage):
    interrupted = False
    require_signal = False
    busy_session = None

    def run(self):
        try:
            super().run()
        except WorkerUnavailable as error:
            if self.case.retained:
                self.case.add_evidence('unresolved-worker', {'problem': str(error)})
                self.case.check(self.case.planned['assertions'][len(self.case.steps)], None)
            self.case.block('setup', {'capability': 'owned-' + self.backend + '-child', 'problem': str(error)})

    def prepare_image_prerequisites(self):
        self.root = directory_runtime()
        self.lock = HostLock(LocalTransport(), self.identity, self.owner['token'], self.owner['operation'])
        try:
            self.processes = DarwinProcesses(self.identity.uid)
            self.processes.token(os.getpid())
            installed_paths(self.installed, self.backend)
            self.check_owner()
        except (AttributeError, OSError, ValueError, KeyError, RuntimeError) as error:
            raise WorkerUnavailable(str(error)) from error

    def check_owner(self):
        if (self.owner['operation'] != self.case.plan['round'] or self.lock.inspect() != self.owner
                or not installed_under_lock(self.package, self.owner)):
            raise ValueError('Mac worker loss requires the original active package and machine lock')

    def session(self):
        cipher = mount_root_metadata(self.source.lstat())
        if ((cipher['device'], cipher['inode']) != self.source_identity or cipher['uid'] != self.identity.uid
                or cipher['mode'] != 0o40700):
            raise ValueError('the private ciphertext directory changed')
        return bound_worker_session(self.root, self.identity.uid, self.source, self.mountpoint,
                                    self.backend, cipher)

    def live_worker(self, label):
        self.check_owner()
        if self.observe(label) != self.volume:
            raise ValueError('the original FSKit mount changed')
        binding = self.session()
        directory = self.root / binding['name']
        session = private_session_record(directory / 'session.json', self.identity.uid)
        row = mount_record(self.mounts(label + '-worker-table'), self.mountpoint)
        fence = None
        if self.backend == 'cryptomator':
            fence = {'armed': True, 'identity': identity_of(self.underlay),
                     'owner': self.identity.uid, 'original_mode': self.underlay['mode'] & 0o7777}
        if (not row or session['mount_identity'] != row or session['mounted_directory'] != identity_of(self.volume['root'])
                or session.get('fence') != fence or os.path.lexists(directory / 'backend-result.json')
                or os.path.lexists(self.root / ('failed-' + binding['name']))):
            raise ValueError('the original supervised mount or fence is unavailable')
        if label == 'fault-first':
            self.mount_row = row
        elif row != self.mount_row:
            raise ValueError('the original FSKit table entry changed')
        return binding, worker_tokens(self.processes, binding, self.installed, self.root)

    def interrupt(self, writer=None):
        try:
            binding, tokens = self.live_worker('fault-first')
            self.case.add_evidence('fault-worker', {'session': binding, 'mount': self.volume,
                                   'audit_sha256': [hashlib.sha256(token).hexdigest() for token in tokens]})
            if self.live_worker('fault-final') != (binding, tokens):
                raise ValueError('original task tokens or private session changed')
            if writer is not None and writer.poll() is not None:
                raise ValueError('C07 SQLite writer exited before the fault')
            self.monitor_token = tokens[0]
            self.processes.interrupt(tokens[1])
        except (OSError, KeyError, ValueError, TypeError, RuntimeError) as error:
            if self.case.retained:
                raise
            raise WorkerUnavailable(str(error)) from error
        self.interrupted = True
        self.case.check('fault-target-exited', wait_until(lambda: self.processes.info(binding['worker']['pid']) is None))
        return binding

    def runtime_released(self, binding, output):
        name = binding['name']
        if (os.path.lexists(self.root / name) or os.path.lexists(self.root / ('failed-' + name))
                or case_sessions(self.source, self.mountpoint)
                or any(self.processes.info(binding[role]['pid']) is not None for role in ('worker', 'monitor'))):
            return False
        return (not self.require_signal and b'Backend exit result is unavailable' in output
                or b'Backend did not confirm a clean close' in output
                and f'signal Some({int(signal.SIGKILL)})'.encode() in output)

    def close_fault(self, binding):
        self.check_owner()
        self.image.observe('fault-close-backing')
        row = mount_record(self.mounts('fault-close-table'), self.mountpoint)
        if (self.session() != binding or row not in (None, self.mount_row)
                or self.probe.mount_present(self.mountpoint) != (row is not None)
                or (row is None and identity_of(mount_root_metadata(Path(self.mountpoint).lstat()))
                    != identity_of(self.underlay))):
            raise ValueError('the interrupted folder session changed')
        argv = [self.binary, 'unmount', '--method', self.backend, str(self.source)]
        result = self.case.operation('fault-close-cli', argv, self.case.work, self.environment, timeout_seconds=90)
        self.case.check('fault-close-reported', result['status'] == 'completed' and result['exit'] == 1,
                        argv=argv, exit_value=result['exit'], log=result['published_log'],
                        failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')
        output = bounded_regular_file(result['log'], 65536)
        if (self.case.recipe['id'] == 'R03'
                and b'Directory is busy or native unmount failed; session preserved.' in output):
            self.busy_session = binding
            self.case.add_evidence('fault-busy', dict(session_preserved=True))
        released = (not self.probe.mount_present(self.mountpoint) and self.plaintext_closed('fault-closed')
                    and mount_root_metadata(Path(self.mountpoint).lstat()) == self.underlay)
        self.case.check('fault-session-removed', released and self.runtime_released(binding, output))
        self.interrupted = False

    def retire(self, label, *, cleanup=False):
        if self.source_identity is not None and case_sessions(self.source, self.mountpoint):
            return False
        return super().retire(label, cleanup=cleanup)

    def release_busy_session(self):
        from .macos_folder_recovery import close_session

        binding = self.busy_session
        point = Path(self.mountpoint)

        def detached():
            return (not self.probe.mount_present(self.mountpoint)
                    and (self.backend == 'cryptomator' or self.processes.info(binding['monitor']['pid']) is None))

        if (not binding or self.case.retained or self.case.status != 'FAIL'
                or not wait_until(detached)
                or not self.plaintext_closed('fault-release', cleanup=True)
                or identity_of(mount_root_metadata(point.lstat())) != identity_of(self.underlay)
                or self.session() != binding):
            raise ValueError('The interrupted FSKit session needs verified recovery')
        self.check_owner()
        request = dict(binding=binding, cli=self.binary, sha256=self.installed['files']['Contents/MacOS/lurker']['sha256'])
        if self.backend == 'cryptomator' and self.processes.info(binding['monitor']['pid']) is not None:
            request['fence'] = hashlib.sha256(self.monitor_token).hexdigest()
        elif mount_root_metadata(point.lstat()) != self.underlay:
            raise ValueError('The mount directory changed before release')

        def close(argv):
            result = self.case.cleanup_operation('fault-session', argv, self.case.work, self.environment, timeout_seconds=90)
            if result['status'] != 'completed' or self.case.retained:
                raise ValueError('The cleanup command did not finish')
            return result['exit'], bounded_regular_file(result['log'], 65536)

        close_session(request, self.root, self.source, point, self.processes, close=close)
        if mount_root_metadata(point.lstat()) != self.underlay:
            raise ValueError('The original mount directory changed')
        self.volume = None
        self.interrupted = False

    def cleanup(self):
        try:
            self.check_owner()
            if self.interrupted:
                self.release_busy_session()
        except (ValueError, RuntimeError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
            return {'clean': False, 'problem': str(error)}
        return super().cleanup()

    def workload(self, passphrase):
        self.underlay = mount_root_metadata(Path(self.mountpoint).lstat())
        for phase in PHASES:
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase,
                          backend=self.backend if phase == 'write' else 'auto')
            self.volume = self.observe(phase + '-mounted')
            self.case.check(phase + '-mount-identified', True)
            verify_macos_storage_workload(self, phase, self.volume, compiled=self.compiled)
            if phase == 'write':
                self.case.check('write-volume-before-close', self.observe('write-before') == self.volume)
                self.close_fault(self.interrupt())
            else:
                self.close(phase + '-close', phase + '-volume-before-close')
                self.case.check(phase + '-detached', self.plaintext_closed(phase + '-closed')
                                and not case_sessions(self.source, self.mountpoint)
                                and mount_root_metadata(Path(self.mountpoint).lstat()) == self.underlay)
            self.volume = None


def worker_loss_case(case, inputs, identity, state, owner, archive):
    if case.recipe['id'] == 'C07':
        from .macos_fence_campaign import MacFenceCampaign, fence_recipe
        if case.plan['schema'] != 3 or not case.plan['round'].startswith('campaign-'):
            raise ValueError('C07 requires its own disposable Mac campaign')
        lifecycle, expected = MacFenceCampaign, fence_recipe()
    else:
        lifecycle, expected = MacWorkerLoss, macos_worker_loss_recipe(case.recipe['parameters']['backend'])
    admit_image_case(case, identity, expected)
    if not isinstance(owner, dict) or any(owner.get(field) != getattr(identity, field)
                                          for field in ('host_id', 'uid', 'machine', 'boot')):
        raise ValueError('Mac worker loss requires the original host identity')
    lifecycle(case, inputs, identity, state, owner, archive).run()
