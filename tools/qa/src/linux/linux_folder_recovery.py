"""Run the installed R03 folder worker recovery cases on Linux."""

import hashlib
import os
from pathlib import Path
import platform
import signal
from zipfile import ZipFile

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import atomic_bytes, bounded_regular_file, sha256_file
from lurker_lab.suites.directories.worker_loss import DirectoryWorkerLoss
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.qualification_scope import linux_worker_loss_key
from .linux_directory_worker import interrupt_with_writer
from .linux_preferences import LinuxDirectory


OPERATION = "linux-folder-recovery"
RUNTIME = ("import os,signal,sqlite3\nfd=os.pidfd_open(os.getpid())\n"
           "try: signal.pidfd_send_signal(fd,0)\nfinally: os.close(fd)\n")
PAYLOAD = bytes(range(256)) * 32
PAYLOAD_DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


def linux_folder_recovery_recipe(host, backend):
    checks = [assertion('installed-artifact-match'), assertion('linux-recovery-runtime-ready'),
              assertion('native-inventory-readable'), assertion('plain-private-backing'),
              assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('ciphertext-directory-owned')]
    for phase in ('write', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified')))
        if phase == 'write':
            checks.extend((assertion('committed-file', PAYLOAD_DIGEST), assertion('fault-target-exited', int(signal.SIGKILL)),
                           assertion('fault-close-exit', {'min': 1, 'max': 255}, 'integer-range'),
                           assertion('fault-close-reported', {'close_error': True, 'exit_explained': True}),
                           assertion('fault-session-removed', {'mounted': False, 'sessions': 0, 'journal': False, 'archive': False})))
        else:
            checks.extend((assertion('reopened-file', PAYLOAD_DIGEST), assertion('database-integrity'),
                           assertion('committed-row', PAYLOAD_DIGEST), assertion('verify-volume-before-close'),
                           assertion('verify-close-exit', 0), assertion('verify-detached', {'mounted': False, 'sessions': 0})))
    checks.extend(assertion(name) for name in ('installed-source-unchanged', 'plain-private-retired',
                                               'native-inventory-restored', 'cleanup-complete'))
    return {"schema": 1, "key": linux_worker_loss_key(host, backend),
            "id": "R03", "host": host, "suite": "regression", "operation": OPERATION, "artifact_kind": "installed",
            "timeout_seconds": 1800, "requires": [key_for(host, "B05")], "fixture": "encrypted-directory",
            "privilege": "login-user", "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"backend": backend}, "assertions": checks}


def close_observation(output):
    return {'close_error': b'backend close failed' in output,
            'exit_explained': (b'Backend exit result is unavailable' in output
                               or f'signal Some({int(signal.SIGKILL)})'.encode() in output)}


def readback(case, point):
    from contextlib import closing
    import sqlite3

    step = 'reopened-file'
    try:
        case.check(step, sha256_file(point / 'durable data'))
        step = 'database-integrity'
        sizes = {}
        for name in ('profile.sqlite', 'profile.sqlite-wal', 'profile.sqlite-shm'):
            try:
                sizes[name] = (point / name).lstat().st_size
            except FileNotFoundError:
                sizes[name] = None
        case.add_evidence('fault-sqlite-readback', sizes)
        database = point / 'profile.sqlite'
        with closing(sqlite3.connect(database.as_uri() + '?mode=rw', uri=True)) as connection:
            case.check(step, bool(sizes['profile.sqlite'])
                       and connection.execute('PRAGMA integrity_check').fetchall() == [('ok',)])
            step = 'committed-row'
            row = connection.execute('SELECT value FROM committed WHERE id=1').fetchone()
    except (sqlite3.Error, OSError) as error:
        case.check(step, {'error': type(error).__name__, 'errno': getattr(error, 'errno', None),
                          'sqlite': getattr(error, 'sqlite_errorname', None)})
        return
    case.check(step, hashlib.sha256(row[0]).hexdigest() if row and type(row[0]) is bytes else None)


class LinuxWorkerLoss(DirectoryWorkerLoss, LinuxDirectory):
    """Use the private case directory as the plain backing. No image is necessary."""

    filesystem = 'private'
    interrupt_worker = interrupt_with_writer

    def backing_action(self, action, label, *, cleanup=False):
        parent = self.backing_parent
        if action == 'prepare':
            self.case.resources.grant(['payload'])
            parent.mkdir(mode=0o700)
        directory = dict(path=str(parent), **mount_root_metadata(parent.lstat()))
        if action == 'retire':
            if (directory != self.backing['directory']
                    or self.cipher is not None and mount_root_metadata(self.vault.lstat()) != self.cipher):
                raise ValueError('The private directory changed before release')
            return {'status': 'retired'}
        return {'status': 'ready', 'directory': directory}

    def prepare_mountpoint(self):
        self.point.mkdir(mode=0o700)

    def exercise(self, secret):
        case = self.case
        self.create_vault(secret)
        for phase in ('write', 'verify'):
            self.terminal(phase, 'mount', [self.vault, self.point], secret)
            mount = self.observe_mount()
            self.record_mount(phase + '-mount', mount)
            case.check(phase + '-mount-identified', self.backing_action('observe', phase) == self.backing)
            if phase == 'write':
                file = self.point / 'durable data'
                atomic_bytes(file, PAYLOAD)
                case.check('committed-file', sha256_file(file))
                binding, sent = self.request_worker_exit()
                case.check('fault-target-exited', sent)
                result = self.bound_close()
                case.check('fault-close-exit', result['exit'], argv=result['argv'], exit_value=result['exit'],
                           duration_ms=result['duration_ms'], log=result['published_log'],
                           failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')
                case.check('fault-close-reported', close_observation(bounded_regular_file(result['log'], 65536)))
                root, name = self.session_root(), binding['name']
                case.check('fault-session-removed', self.directory_state() | {
                    'journal': os.path.lexists(root / name), 'archive': os.path.lexists(root / ('failed-' + name))})
            else:
                readback(case, self.point)
                case.check('verify-volume-before-close', self.observe_mount() == mount)
                case.command('verify-close-exit', [self.cli, 'unmount', str(self.point)], case.work, self.environment)
                case.check('verify-detached', self.directory_state())
        installed = installed_package_unchanged(self.state)
        case.add_evidence('folder-recovery-installed-final', installed)
        case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)


def linux_folder_recovery_case(case, inputs, identity, state, owner):
    case.guard()
    backend = case.recipe["parameters"]["backend"]
    expected = linux_folder_recovery_recipe(identity.host_id, backend)
    if (identity.system != platform.system() or identity.system != "Linux"
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned["key"] != expected["key"]):
        raise ValueError("Linux recovery requires its frozen Linux login-user case")
    fixture = LinuxWorkerLoss(case, inputs, identity, state, owner)
    fixture.state = state
    fixture.backing_parent = case.work / 'payload' / f'lurker-folder-crash-{backend}-{fixture.transaction}'
    fixture.point = vars(case).get('fuse_parent', fixture.backing_parent) / 'mounted vault'
    runtime = case.operation("folder-recovery-runtime", [inputs.tools["python"], "-I", "-S", "-B", "-c", RUNTIME],
                             case.work, fixture.environment, timeout_seconds=30)
    if runtime["status"] == "completed" and runtime["exit"] != 0 and not case.retained:
        case.block("setup", {"capability": "linux.sqlite3-pidfd"})
    case.check("linux-recovery-runtime-ready", runtime["status"] == "completed" and runtime["exit"] == 0 and not case.retained)
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("The SQLite writer requires the frozen suite archive")
    fixture.script = case.work / "sqlite_writer.py"
    with ZipFile(inputs.tools_archive) as archive:
        writer = archive.getinfo("lurker_lab/suites/native/sqlite_writer.py")
        if not 0 < writer.file_size <= 256 * 1024:
            raise ValueError("Invalid SQLite writer size")
        atomic_bytes(fixture.script, archive.read(writer))
    fixture.run()
