"""C07 checks the Cryptomator underlay after unexpected FSKit detach."""

import ctypes
import os
from pathlib import Path
import signal

from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.records import bounded_regular_file
from lurker_lab.suites.bsd.bsd_worker_loss import private_session_record
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.directories.directory_preferences import case_sessions
from .macos_directory_storage import OPERATION
from .macos_fence_payload import fence_payload
from .macos_preferences import macos_preferences_recipe
from .macos_worker_loss import MacWorkerLoss, WorkerUnavailable, wait_until
from lurker_lab.suites.storage.storage_case_inputs import require_sqlite_runtime


def fence_recipe():
    base = macos_preferences_recipe('cryptomator')
    names = ('installed-artifact-match', 'sqlite-runtime-ready', 'native-inventory-readable',
             'plain-apfs-image-admitted', 'create-terminal-protocol', 'create-exit', 'ciphertext-directory-owned',
             'write-terminal-protocol', 'write-exit', 'write-mount-identified', 'file-and-wal-committed',
             'fault-target-exited', 'crash-detached', 'plaintext-denied', 'replacement-refused',
             'both-directories-unchanged', 'fault-close-reported', 'fault-session-archived',
             'reopen-terminal-protocol', 'reopen-exit', 'reopen-mount-identified', 'committed-records-intact',
             'reopen-volume-before-close', 'reopen-close-exit', 'normal-close-restored',
             'apfs-backing-retired', 'installed-source-unchanged', 'cleanup-complete')
    return base | {'id': 'C07', 'key': base['key'].replace('/R02/', '/C07/').replace('/default', '/cryptomator-fence'),
                   'suite': 'storage', 'operation': OPERATION,
                   'assertions': [assertion(name, 0 if name.endswith('-exit') else True) for name in names]}


def denied(path, original):
    protected = original | {'mode': 0o40000}
    if mount_root_metadata(path.lstat()) != protected:
        return False
    try:
        fd = os.open(path / 'forbidden plaintext', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except PermissionError:
        return mount_root_metadata(path.lstat()) == protected
    os.close(fd)
    return False


class MacFenceCampaign(MacWorkerLoss):
    mount_mode = 0o750
    require_signal = True

    def prepare_payload(self, archive):
        require_sqlite_runtime(self.case, self.inputs, self.environment)

    def prepare_image_prerequisites(self):
        super().prepare_image_prerequisites()
        try:
            self.rename = self.processes.system.renameatx_np
            self.rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        except AttributeError as error:
            raise WorkerUnavailable('C07 requires exclusive directory renames') from error

    def move_protected(self, source, target):
        held = open_mount_directory(str(self.mount_parent))
        try:
            if (mount_root_metadata(os.fstat(held)) != self.parent or source.parent != target.parent
                    or source.parent != self.mount_parent or self.probe.mount_present(self.mountpoint)
                    or not denied(source, self.underlay)):
                raise ValueError('C07 lost the original protected directory')
            # RENAME_EXCL from <sys/stdio.h> also rejects an empty destination.
            if self.rename(held, os.fsencode(source.name), held, os.fsencode(target.name), 4):
                raise OSError(ctypes.get_errno(), 'exclusive C07 directory move failed')
            if not denied(target, self.underlay):
                raise ValueError('C07 directory identity or permissions changed during the move')
        finally:
            os.close(held)

    def original_directory(self, point):
        self.parent = mount_root_metadata(self.mount_parent.lstat())
        if self.parent['mode'] != 0o40700 or self.parent['uid'] != self.identity.uid:
            raise ValueError('C07 requires a private mountpoint parent')
        held = open_mount_directory(str(point))
        try:
            before = mount_root_metadata(os.fstat(held))
            if (self.probe.mount_present(self.mountpoint) or before != mount_root_metadata(point.lstat())
                    or before['uid'] != self.identity.uid or before['mode'] != 0o40700 or os.listdir(held)):
                raise ValueError('C07 requires an empty private mountpoint')
            os.fchmod(held, self.mount_mode)
            return before | {'mode': 0o40000 | self.mount_mode}
        finally:
            os.close(held)

    def detached_guardian(self, binding, label):
        self.check_owner()
        if (self.probe.mount_present(self.mountpoint) or not self.plaintext_closed(label)
                or self.session() != binding or self.processes.token(binding['monitor']['pid']) != self.monitor_token):
            raise ValueError('C07 lost the original detached session or fence guardian')

    def response(self, directory, restored):
        request = private_session_record(directory / 'fence-restore-request.json', self.identity.uid)
        response = private_session_record(directory / 'fence-restore-result.json', self.identity.uid)
        nonce = request['nonce']
        if (not isinstance(nonce, str) or not 1 <= len(nonce) <= 39 or not nonce.isascii() or not nonce.isdecimal()
                or response['nonce'] != nonce or response['restored'] is not restored):
            raise ValueError('C07 lacks the matching fence guardian response')
        self.case.add_evidence('fence-restored' if restored else 'fence-refused',
                               {'nonce': nonce, 'restored': restored})
        return nonce

    def archived(self, binding, output):
        directory = self.root / ('failed-' + binding['name'])
        return super().archived(binding, output) and self.response(directory, True) != self.refused_nonce

    def replacement(self, binding, point):
        case = self.case
        moved = point.with_name('original-underlay')
        self.detached_guardian(binding, 'before-replacement')
        directory = self.root / binding['name']
        if any(os.path.lexists(directory / f'fence-restore-{name}.json') for name in ('request', 'result')):
            raise ValueError('C07 detected an earlier fence recovery request')
        case.check('plaintext-denied', denied(point, self.underlay))
        self.move_protected(point, moved)
        point.mkdir(mode=0o700)
        replacement = mount_root_metadata(point.lstat())
        self.detached_guardian(binding, 'with-replacement')
        if (replacement['mode'] != 0o40700 or replacement['uid'] != self.identity.uid
                or replacement['device'] != self.underlay['device'] or replacement['inode'] == self.underlay['inode']
                or not denied(moved, self.underlay)):
            raise ValueError('C07 cannot identify both private directories')
        argv = [self.binary, 'unmount', '--method', self.backend, str(self.source)]
        result = case.operation('replacement-close-cli', argv, case.work, self.environment, timeout_seconds=90)
        refused = (result['status'] == 'completed' and result['exit'] == 1
                   and b'Fence restoration refused' in bounded_regular_file(result['log'], 65536))
        case.check('replacement-refused', refused, argv=argv, exit_value=result['exit'], log=result['published_log'],
                   failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')
        self.detached_guardian(binding, 'after-replacement')
        self.refused_nonce = self.response(directory, False)
        original = mount_root_metadata(moved.lstat())
        current = mount_root_metadata(point.lstat())
        case.add_evidence('fence-inodes', {'before': self.underlay, 'protected': original,
                                          'replacement_before': replacement, 'replacement_after': current})
        case.check('both-directories-unchanged', current == replacement and not os.listdir(point)
                   and denied(moved, self.underlay))
        if mount_root_metadata(self.mount_parent.lstat()) != self.parent or mount_root_metadata(point.lstat()) != replacement:
            raise ValueError('C07 replacement changed before removal')
        point.rmdir()
        self.move_protected(moved, point)
        self.detached_guardian(binding, 'before-recovery')

    def workload(self, passphrase):
        case, point = self.case, Path(self.mountpoint)
        self.underlay = self.original_directory(point)
        self.terminal('write', 'mount', [str(self.source), self.mountpoint], passphrase)
        self.volume = self.observe('write-mounted')
        case.check('write-mount-identified', True)
        with fence_payload(self, 'commit') as writer:
            case.check('file-and-wal-committed', self.observe('committed') == self.volume)
            binding = self.interrupt(writer)
            detached = wait_until(lambda: not self.probe.mount_present(self.mountpoint))
            case.check('crash-detached', detached and writer.poll() is None and self.plaintext_closed('crash-detach'))
        path = self.root / binding['name'] / 'backend-result.json'
        if not wait_until(lambda: os.path.lexists(path)) or self.session() != binding:
            raise ValueError('C07 requires the original JVM exit record')
        terminal = private_session_record(path, self.identity.uid)
        if terminal['signal'] != signal.SIGKILL or terminal['code'] is not None or terminal['closed_ack'] is not False:
            raise ValueError('the installed JVM did not report the requested signal')
        self.replacement(binding, point)
        self.close_fault(binding)
        self.volume = None
        self.terminal('reopen', 'mount', [str(self.source), self.mountpoint], passphrase)
        self.volume = self.observe('reopen-mounted')
        case.check('reopen-mount-identified', True)
        with fence_payload(self, 'recover'):
            pass
        case.check('committed-records-intact', True)
        self.close('reopen-close', 'reopen-volume-before-close')
        case.check('normal-close-restored', not self.probe.mount_present(self.mountpoint)
                   and self.plaintext_closed('normal-close') and not case_sessions(self.source, self.mountpoint)
                   and mount_root_metadata(point.lstat()) == self.underlay)
        self.volume = None
