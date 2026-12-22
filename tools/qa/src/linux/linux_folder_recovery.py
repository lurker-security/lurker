"""Run the installed R03 folder worker recovery cases on Linux."""

import hashlib
import os
from pathlib import Path
import platform
import re
import signal

from lurker_lab.suites.campaigns.campaign_assets import stage_scripts
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import atomic_bytes, bounded_regular_file, sha256_file
from lurker_lab.suites.directories.worker_loss import DirectoryWorkerLoss
from lurker_lab.suites.directories.directory_preferences import case_sessions
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES, linux_worker_loss_key
from .linux_directory_worker import interrupt_with_writer
from .linux_preferences import LinuxDirectory


OPERATION = "linux-folder-recovery"
SCRIPTS = ("test-folder-crash.py", "test-folder-backends.py")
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


def early_failure_request(job, report, backend, uid, commit, cli_sha):
    """Match a refused create or first mount before the workload starts."""
    phase = report["failed_stage"]
    root = Path(report["retained"])
    no_session = "lurker: Target must identify exactly one directory session owned by you."
    if (backend not in DIRECTORY_ENGINES or root.parent != job
            or not re.fullmatch("lurker-folder-crash-" + backend + "-[a-z0-9_]{8}", root.name)
            or report["os"] != "Linux" or report["backend"] != backend or report["status"] != "failed"
            or report["source_commit"] != commit or report["cli_sha256"] != cli_sha
            or phase not in ("create", "mount") or not report["error"].startswith(f"{phase} exit=1:")
            or report["ordinary_cleanup_exit"] != 1 or "killed" in report or "fsync_complete" in report
            or report["ordinary_cleanup_error"].strip() != no_session):
        raise ValueError("The initial directory command or normal cleanup differs.")
    return dict(action="check-folder", root=str(root), uid=uid, phase=phase)


def unused_folder(request):
    root, uid = Path(request["root"]), request["uid"]
    source, point = root / "encrypted vault", root / "mounted vault"
    if str(root) in Path("/proc/self/mountinfo").read_text():
        raise ValueError("The original folder still has a mount.")
    if not uid or os.getuid() != uid or os.geteuid() != uid or root.resolve(strict=True) != root:
        raise ValueError("The private folder or login owner changed.")
    folders = [root, source]
    if request["phase"] == "mount" and os.path.lexists(point):
        folders.append(point)
    for folder in folders:
        info = folder.lstat()
        if info.st_mode != 0o40700 or info.st_uid != uid:
            raise ValueError("The private folder owner or mode changed.")
    if (set(root.iterdir()) != set(folders[1:]) or point in folders and any(point.iterdir())
            or case_sessions(source, point)):
        raise ValueError("The original folder still has a session or other output.")
    return {"clean": True, "preserved": str(source)}


def early_failure_inputs(owner, case, job, evidence, package):
    backend = case["key"].split("/")[2]
    command = evidence("R03", "folder-worker-loss-command")
    before = evidence("R03", "folder-recovery-before")
    python = evidence("B05", "package-prepare-command")["argv"][2]
    retained = dict(kind=OPERATION, reason="protocol", operation=str(job))
    cli = "/usr/lib/lurker/bin/lurker"
    step = case["steps"][-1]
    if (case["key"] != linux_worker_loss_key(owner["host_id"], backend) or case["cleanup"] != "retained"
            or step["id"] != "worker-loss-recovery" or any(s["status"] != "PASS" for s in case["steps"][:-1])
            or command["status"] != "completed" or command["exit"] != 1 or command["retained"]
            or command["argv"] != step["argv"] or step["argv"][-4:] != ["--work-root", str(job), cli, backend]
            or not before["valid"] or before != evidence("R03", "folder-recovery-after")
            or evidence("R03", "retained-resources")["resources"] != [retained]
            or evidence("B06", "package-probe-observation")["candidate_processes"] != []
            or not re.fullmatch(r"/usr/bin/python3(?:\.[0-9]+)?", python)):
        raise ValueError("The failed directory command or storage inventory differs.")
    request = early_failure_request(job, evidence("R03", "folder-worker-loss-result"), backend, owner["uid"],
                                    package["product_commit"], package["files"][cli[1:]]["sha256"])
    return python, request, before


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
        parent = self.point.parent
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
    fixture.point = case.work / 'payload' / f'lurker-folder-crash-{backend}-{fixture.transaction}' / 'mounted vault'
    runtime = case.operation("folder-recovery-runtime", [inputs.tools["python"], "-I", "-S", "-B", "-c", RUNTIME],
                             case.work, fixture.environment, timeout_seconds=30)
    if runtime["status"] == "completed" and runtime["exit"] != 0 and not case.retained:
        case.block("setup", {"capability": "linux.sqlite3-pidfd"})
    case.check("linux-recovery-runtime-ready", runtime["status"] == "completed" and runtime["exit"] == 0 and not case.retained)
    fixture.script = stage_scripts(inputs, case.work, "linux-recovery", SCRIPTS)
    fixture.run()
