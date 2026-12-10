"""Run installed R02 directory engines on their plain Linux Btrfs backing."""

import hashlib
import os
from pathlib import Path
import platform
import secrets
import stat
import sys

from lurker_lab.common.records import json_bytes, sha256_file
from .age_passphrase import terminal_check
from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .catalog import LINUX, assertion, key_for
from .installed import installed_candidate, private_environment
from .linux_guard import administrator_python, root_path
from .linux_plain_btrfs import administrator_plain_btrfs_source, plain_tool
from .linux_state import mount_inventory, storage_restored
from .mount_paths import mount_root_metadata, open_mount_directory
from .mounted_identity import MountGuard, linux_mount_identity, mount_unescape
from .mounted_preferences import preferences_expected, run_preferences_phase
from .private_cleanup import cleanup_private_trees
from .qualification_scope import DIRECTORY_ENGINES
from .storage_inventory import capture_storage


OPERATION = 'linux-preferences'
PHASES = ('first', 'second', 'verify')


def linux_preferences_recipe(host, backend):
    if host not in LINUX or backend not in DIRECTORY_ENGINES:
        raise ValueError('Linux R02 requires an assigned directory engine')
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'plain-btrfs-backing')]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified'), assertion(phase + '-preferences-match'),
                       assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-detached')))
    checks.extend((assertion('plain-btrfs-retired'), assertion('native-inventory-restored'), assertion('cleanup-complete')))
    return {'schema': 1, 'key': f'{host}/R02/{backend}/btrfs/backing/file-backed-dir/mixed/cli/passphrase/none/default',
            'id': 'R02', 'host': host, 'suite': 'regression', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'encrypted-directory',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend}, 'assertions': checks}


def writable_fuse(mount):
    kind = mount['filesystem']
    return (kind == 'fuse' or kind.startswith('fuse.')) and mount['readonly'] is False


def login_preferences(request):
    if (platform.system() != 'Linux' or not 0 < os.getuid() == os.geteuid()
            or not isinstance(request, dict) or set(request) != {'schema', 'phase', 'mount', 'work'}
            or type(request['schema']) is not int or request['schema'] != 1 or request['phase'] not in PHASES):
        raise ValueError('Linux preferences require the assigned login and fixed phase request')
    work, mount = Path(request['work']), request['mount']
    if (work != work.resolve(strict=True) or mount['mountpoint'] != str(work / 'payload/mount')
            or mount['system'] != 'Linux' or not writable_fuse(mount)):
        raise ValueError('Linux preferences require the exact writable mount in the case directory')
    with MountGuard(mount['mountpoint'], mount, os.getuid()) as guard:
        records = run_preferences_phase(guard, request['phase'])
    return {'schema': 1, 'status': 'PASS', 'uid': os.getuid(), 'phase': request['phase'], 'mount': mount, 'records': records}


def main():
    try:
        data = sys.stdin.buffer.read(65537)
        if len(data) > 65536:
            raise ValueError('Linux preferences request exceeds its size limit')
        result = login_preferences(load_json(data))
    except (OSError, ValueError, TypeError, KeyError) as error:
        sys.stdout.buffer.write(json_bytes({'status': 'FAIL', 'error': str(error)}))
        return 1
    sys.stdout.buffer.write(json_bytes(result))
    return 0


def case_sessions(vault, point):
    root = Path('/tmp') / f'lurker-folders-{os.getuid()}'
    if not os.path.lexists(root):
        return []
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Linux directory runtime has unsafe ownership')
    selected = []
    for path in root.glob('session-*/session.json'):
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError('Linux directory session has unsafe ownership')
        record = load_json(bounded_regular_file(path, 65536))
        if record.get('source') == str(vault) or record.get('mountpoint') == str(point):
            selected.append(record)
    return selected


class LinuxPreferences:
    def __init__(self, case, inputs, identity, state, owner):
        self.case, self.inputs, self.identity = case, inputs, identity
        self.backend = case.recipe['parameters']['backend']
        self.cli = installed_candidate(case, state)
        self.environment = private_environment(case, inputs)
        try:
            self.sudo = str(root_path(identity.sudo))
            self.admin = administrator_python()
            for name in ('mkfs.btrfs', 'mount', 'umount'):
                plain_tool(name)
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'linux.plain-btrfs-tools', 'problem': str(error)})
        self.owner = owner
        self.transaction = hashlib.sha256((owner['token'] + case.planned['key']).encode()).hexdigest()[:32]
        self.program = administrator_plain_btrfs_source()
        self.point = case.work / 'payload/mount'
        self.backing = self.vault = self.cipher = None

    def backing_action(self, action, label, *, cleanup=False):
        request = {'schema': 1, 'action': action, 'transaction': self.transaction, 'lock': self.owner}
        argv = [self.sudo, '-n', '--', self.admin, '-I', '-S', '-B', '-c', self.program]
        command = self.case.cleanup_operation if cleanup else self.case.operation
        result = command(label, argv, self.case.work, self.environment, timeout_seconds=150, control_input=json_bytes(request))
        report = load_json(bounded_regular_file(result['log'], 65536))
        self.case.add_evidence(label + '-observation', report)
        if (result['status'] != 'completed' or result['exit'] != 0 or self.case.retained
                or report.get('transaction') != self.transaction):
            raise ValueError(f'Plain Btrfs {action} did not complete for the assigned fixture')
        return report

    def terminal(self, label, action, operands, secret):
        command = [self.cli, action, '--type', self.backend, *map(str, operands)]
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        result = self.case.private_terminal_operation(label, command, self.case.work, self.environment, self.inputs,
                                                      prompts, [secret] * len(prompts), timeout_seconds=150)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def close_argv(self):
        return [self.cli, 'unmount', '--type', self.backend, str(self.point)]

    def mount_identity(self):
        descriptor = open_mount_directory(str(self.point))
        try:
            return linux_mount_identity(str(self.point), descriptor)
        finally:
            os.close(descriptor)

    def observe_mount(self):
        current = self.mount_identity()
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['root']['uid'] != self.identity.uid or current['root']['device'] == self.cipher['device']
                or not writable_fuse(current)):
            raise ValueError('Linux plaintext mount differs from the assigned ciphertext fixture')
        [session] = case_sessions(self.vault, self.point)
        raw = session['mount_identity']
        if (session['backend'] != self.backend or session['source'] != str(self.vault) or session['mountpoint'] != str(self.point)
                or session['source_identity'] != {name: self.cipher[name] for name in ('device', 'inode')}
                or raw not in Path('/proc/self/mountinfo').read_text().splitlines()):
            raise ValueError('Installed directory session differs from the assigned native mount')
        [row] = mount_inventory(raw)
        if str(row['id']) != current['mount_id'] or mount_unescape(row['mountpoint']) != str(self.point):
            raise ValueError('Installed directory session refers to a different native mount ID')
        return current

    def payload(self, phase, mount):
        tools = self.inputs.tools_archive
        if tools is None or sha256_file(tools) != self.inputs.tools_sha256:
            raise ValueError('Linux preferences worker differs from the frozen suite archive')
        program = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
                   'from lurker_lab.suites.linux_preferences import main;raise SystemExit(main())')
        argv = [self.inputs.tools['python'], '-I', '-S', '-B', '-c', program, str(tools)]
        request = {'schema': 1, 'phase': phase, 'mount': mount, 'work': str(self.case.work)}
        result = self.case.operation(phase + '-preferences', argv, self.case.work, self.environment, timeout_seconds=120,
                                     control_input=json_bytes(request))
        try:
            report = load_json(bounded_regular_file(result['log'], 65536))
        except (OSError, ValueError):
            report = {}
        self.case.add_evidence(phase + '-preferences-observation', report)
        expected = {'schema': 1, 'status': 'PASS', 'uid': self.identity.uid, 'phase': phase,
                    'mount': mount, 'records': preferences_expected(phase)}
        self.case.check(phase + '-preferences-match', result['exit'] == 0 and not self.case.retained and report == expected,
                        argv=argv, exit_value=result['exit'], duration_ms=result['duration_ms'], log=result['published_log'])

    def exercise(self, secret):
        case = self.case
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.terminal('create', 'create', [self.vault], secret)
        self.cipher = mount_root_metadata(self.vault.lstat())
        case.check('ciphertext-directory-owned', stat.S_ISDIR(self.cipher['mode']) and self.cipher['uid'] == self.identity.uid
                   and self.cipher['device'] == self.backing['directory']['device'])
        self.point.parent.mkdir(mode=0o700)
        self.point.mkdir(mode=0o700)
        for phase in PHASES:
            self.terminal(phase, 'mount', [self.vault, self.point], secret)
            native = self.observe_mount()
            case.add_evidence(phase + '-native-mount', native)
            case.check(phase + '-mount-identified', self.backing_action('observe', phase + '-backing') == self.backing)
            self.payload(phase, native)
            case.check(phase + '-volume-before-close', self.observe_mount() == native)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-detached', not os.path.ismount(self.point) and not case_sessions(self.vault, self.point))

    def cleanup(self, before):
        case = self.case
        retired, stable = False, False
        try:
            if case.retained:
                return retired, stable
            if os.path.ismount(self.point):
                self.observe_mount()
                result = case.cleanup_operation('preferences-close-owned', self.close_argv(), case.work, self.environment)
                if result['exit'] != 0 or case.retained or os.path.ismount(self.point):
                    return retired, stable
            if self.vault is not None and case_sessions(self.vault, self.point):
                return retired, stable
            retired = self.backing_action('retire', 'preferences-retire-backing', cleanup=True)['status'] == 'retired'
            _, after = capture_storage(case, self.inputs, self.identity, self.environment, 'preferences-storage-after', cleanup=True)
            stable = storage_restored(before, after) and not case.retained
            return retired, stable
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('preferences-cleanup-error', {'problem': str(error)})
            return retired, stable

    def run(self):
        case = self.case
        _, before = capture_storage(case, self.inputs, self.identity, self.environment, 'preferences-storage-before')
        if before.get('valid') is not True:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', True)
        case.cleanup = 'unknown'
        try:
            self.backing = self.backing_action('prepare', 'preferences-prepare-backing')
            if self.backing['status'] == 'blocked':
                case.cleanup = 'not-needed'
                case.block('setup', {'capability': 'case-storage-capacity', **self.backing})
            case.check('plain-btrfs-backing', self.backing['status'] == 'ready')
            self.exercise(secrets.token_urlsafe(24).encode('ascii'))
        finally:
            if case.cleanup != 'not-needed':
                retired, stable = self.cleanup(before)
                clean = retired and stable and cleanup_private_trees(case)['clean'] is True
                case.cleanup = 'clean' if clean else 'retained'
                if not clean:
                    case.retained.append({'kind': 'linux-preferences-backing', 'transaction': self.transaction, 'reason': 'protocol'})
        case.check('plain-btrfs-retired', retired)
        case.check('native-inventory-restored', stable)
        case.check('cleanup-complete', case.cleanup == 'clean')


def linux_preferences_case(case, inputs, identity, state, owner):
    expected = linux_preferences_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != platform.system() or identity.system != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Linux preferences require the original assigned login and recipe')
    LinuxPreferences(case, inputs, identity, state, owner).run()
