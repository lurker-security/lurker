"""Run the fixed preferences workload through a verified native directory vault."""

import hashlib
import os
from pathlib import Path
import platform
import secrets
import stat
import sys

from lurker_lab.common.records import atomic_bytes, json_bytes, sha256_file
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion, key_for
from .directory_busy import exercise_busy_close
from .directory_credential_recipe import REFUSALS, credential_entry_secret
from .directory_duplicate import exercise_duplicate_opens
from .directory_profile import read_directory_profile
from lurker_lab.suites.dragonfly.dragonfly_preferences_observer import dragonfly_preferences_observer, dragonfly_preferences_paths
from lurker_lab.suites.file_crypto.file_objects import object_snapshot, same_protected_object
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import NativeMountProbe
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_preferences import PreferencesInventoryFailure, preferences_expected, run_preferences_phase
from lurker_lab.suites.netbsd.netbsd_cryfs_mapping import cryfs_mount_matches
from lurker_lab.suites.openbsd.openbsd_preferences_observer import openbsd_preferences_observer, openbsd_preferences_paths
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES
from lurker_lab.suites.storage.storage_inventory import capture_storage


PHASES = ('first', 'second', 'verify')


def directory_preferences_recipe(host, backend, filesystem, operation):
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', f'plain-{filesystem}-backing')]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified'), assertion(phase + '-preferences-match'),
                       assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-detached')))
    checks.extend((assertion(f'plain-{filesystem}-retired'), assertion('native-inventory-restored'), assertion('cleanup-complete')))
    return {'schema': 1, 'key': f'{host}/R02/{backend}/{filesystem}/backing/file-backed-dir/mixed/cli/passphrase/none/default',
            'id': 'R02', 'host': host, 'suite': 'regression', 'operation': operation, 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'encrypted-directory',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend}, 'assertions': checks}


def directory_destination_recipe(preferences):
    if preferences['id'] != 'R02':
        raise ValueError('Directory create refusal requires its assigned preferences fixture')
    original = preferences['assertions']
    checks = original[:3] + [assertion('fixture-ready'), assertion('refuse-terminal-protocol'), assertion('refuse-exit', 1)]
    checks.extend(assertion(name) for name in ('refuse-diagnostic', 'destination-unchanged', 'no-active-create-session'))
    pefs = preferences['parameters']['backend'] == 'pefs'
    diagnostic = 'Reserve new private PEFS directory: File exists' if pefs else 'Vault target must not already exist.'
    parameters = preferences['parameters'] | {'force': False, 'private_diagnostics': {
        'refuse': {'existing-destination': diagnostic},
    }}
    if pefs:
        parameters['refusal_prompts'] = ['Passphrase: ', 'Confirm passphrase: ']
    return preferences | {'id': 'V07', 'suite': 'storage', 'key': preferences['key'].replace('/R02/', '/V07/'),
                          'parameters': parameters, 'assertions': checks + original[-3:]}


def directory_wrong_credential_recipe(preferences):
    if preferences['id'] != 'R02':
        raise ValueError('Wrong credential requires its assigned preferences fixture')
    original = preferences['assertions']
    offset = next(index + 1 for index, item in enumerate(original) if item['id'] == 'first-detached')
    refusal = [assertion('wrong-inventory-readable'), assertion('wrong-terminal-protocol'), assertion('wrong-exit', 1),
               assertion('wrong-source-unchanged'), assertion('wrong-native-resources-absent')]
    return preferences | {'id': 'V04', 'suite': 'storage', 'key': preferences['key'].replace('/R02/', '/V04/'),
                          'assertions': original[:offset] + refusal + original[offset:]}


def writable_fuse(mount):
    kind = mount['filesystem']
    return (kind == 'fuse' or kind.startswith('fuse.')) and mount['readonly'] is False


def writable_freebsd_preferences_mount(mount, backend):
    if backend == 'pefs':
        filesystems = {'pefs'}
    elif backend in DIRECTORY_ENGINES:
        subtype = f'fusefs.{backend}'
        # FreeBSD statfs reserves one byte of its 16-byte type name for NUL.
        filesystems = {'fusefs', subtype, subtype[:15]}
    else:
        return False
    return mount['filesystem'] in filesystems and mount['readonly'] is False


def registered_native_mount_matches(identity, mount, system):
    if system == 'dragonfly':
        return isinstance(identity, str) and mount['mount_id'] == 'fsid:' + identity
    prefix = f'{system}-fsid:'
    if not isinstance(identity, str) or not identity.startswith(prefix):
        return False
    try:
        native = load_json(identity.removeprefix(prefix).encode())
        fsid = native['fsid']
        return (isinstance(fsid, list) and len(fsid) == 8 and all(type(value) is int and 0 <= value <= 255 for value in fsid)
                and mount['mount_id'] == 'fsid:' + bytes(fsid).hex() and native['source'] == mount['source']
                and native['target'] == mount['mountpoint'] and native['filesystem'] == mount['filesystem'])
    except (KeyError, TypeError, ValueError):
        return False


def directory_request_fields(system):
    native = {'Linux': (), 'FreeBSD': ('backend', 'compiled'), 'NetBSD': ('compiled', 'vault'),
              'OpenBSD': ('compiled', 'transaction', 'lock'), 'DragonFly': ('compiled', 'transaction', 'lock')}
    return {'schema', 'phase', 'mount', 'work', *native[system]}


def directory_workload_guard(request, system, *, allow_confirmed_reboot=False):
    work, mount = Path(request['work']), request['mount']
    target = work / 'payload/mount'
    if system == 'Linux':
        writable = writable_fuse(mount)
    elif system == 'FreeBSD':
        writable = writable_freebsd_preferences_mount(mount, request['backend'])
    elif system == 'NetBSD':
        writable = cryfs_mount_matches(mount, request['vault'])
    else:
        paths, observer = ((openbsd_preferences_paths, openbsd_preferences_observer) if system == 'OpenBSD'
                           else (dragonfly_preferences_paths, dragonfly_preferences_observer))
        _, target = paths(request['transaction'])
        if not isinstance(request['lock'], dict) or request['lock'].get('uid') != os.getuid():
            raise ValueError('Native preferences require the assigned lock login')
        writable = mount['filesystem'] == 'fuse' and mount['readonly'] is False
    if (work != work.resolve(strict=True) or mount['mountpoint'] != str(target)
            or mount['system'] != system or not writable):
        raise ValueError('Preferences require the exact writable mount in the case directory')
    options = {}
    if system in {'FreeBSD', 'NetBSD'}:
        options['probe'] = NativeMountProbe(request['compiled'])
    if system in {'OpenBSD', 'DragonFly'}:
        boot_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
        read = observer(request['lock'], request['transaction'], **boot_options)
        authority = 'openbsd_authority' if system == 'OpenBSD' else 'dragonfly_authority'
        options['probe'] = NativeMountProbe(request['compiled'], **{authority: lambda path: read('mount')})
    return MountGuard(mount['mountpoint'], mount, os.getuid(), **options)


def login_preferences(request):
    system = platform.system()
    if (system not in {'Linux', 'FreeBSD', 'NetBSD', 'OpenBSD', 'DragonFly'} or not 0 < os.getuid() == os.geteuid()
            or not isinstance(request, dict) or set(request) != directory_request_fields(system)
            or type(request['schema']) is not int or request['schema'] != 1 or request['phase'] not in PHASES):
        raise ValueError('Preferences require the assigned login and fixed phase request')
    with directory_workload_guard(request, system) as guard:
        records = run_preferences_phase(guard, request['phase'])
    return {'schema': 1, 'status': 'PASS', 'uid': os.getuid(), 'phase': request['phase'],
            'mount': request['mount'], 'records': records}


def main():
    try:
        data = sys.stdin.buffer.read(65537)
        if len(data) > 65536:
            raise ValueError('Preferences request exceeds its size limit')
        result = login_preferences(load_json(data))
    except (OSError, ValueError, TypeError, KeyError) as error:
        failure = {'status': 'FAIL', 'error': str(error)}
        if isinstance(error, PreferencesInventoryFailure):
            failure['named_reads'] = error.named_reads
        sys.stdout.buffer.write(json_bytes(failure))
        return 1
    sys.stdout.buffer.write(json_bytes(result))
    return 0


def directory_runtime():
    if platform.system() == 'Darwin':
        import subprocess
        cache = subprocess.check_output(['/usr/bin/getconf', 'DARWIN_USER_CACHE_DIR'], text=True).strip()
        return Path(cache) / 'lurker-run/folders'
    parent = '/run' if platform.system() == 'Linux' else '/var/run'
    return Path(parent) / 'lurker-run' / str(os.getuid()) / 'folders'


def case_sessions(vault, point):
    root = directory_runtime()
    if not os.path.lexists(root):
        return []
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Directory runtime has unsafe ownership')
    selected = []
    for path in root.glob('session-*/session.json'):
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError('Directory session has unsafe ownership')
        record = load_json(bounded_regular_file(path, 65536))
        if record.get('source') == str(vault) or record.get('mountpoint') == str(point):
            selected.append(record)
    return selected


def credential_refusals(lifecycle, vault, point, secret, cli_argv, released):
    case = lifecycle.case
    cancelled = vault.with_name('cancelled')
    if os.path.lexists(cancelled):
        raise ValueError('The cancellation target must be absent')
    refused = ((secret.strip(), 'mount', [vault, point]), (b'', 'mount', [vault, point]),
               (None, 'create', [cancelled]))
    for name, (value, action, operands) in zip(REFUSALS, refused, strict=True):
        result = case.private_terminal_operation(name, cli_argv(action, operands), case.work, lifecycle.environment,
                                                 lifecycle.inputs, ['Passphrase: '], [value], timeout_seconds=120,
                                                 credential_mode=case.recipe['parameters']['terminal_input'])
        terminal_check(case, name + '-terminal-protocol', result)
        case.check(name + '-exit', result['exit'])
        case.check(name + '-publication-absent', not os.path.lexists(cancelled) and not os.path.ismount(point)
                   and released(name))


class DirectoryPreferences:
    compiled = None
    probe = None
    reopen = False

    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        self.case, self.inputs, self.identity = case, inputs, identity
        self.backend = case.recipe['parameters']['backend']
        self.cli = installed_candidate(case, state, after_reboot=after_reboot)
        self.environment = private_environment(case, inputs, after_reboot=after_reboot)
        self.private_trees = ('payload', 'home', 'tmp')
        if after_reboot:
            self.private_trees += ('reboot-home', 'reboot-tmp')
        self.owner = owner
        self.transaction = hashlib.sha256((owner['token'] + case.planned['key']).encode()).hexdigest()[:32]
        self.point = case.work / 'payload/mount'
        self.backing = self.vault = self.cipher = None

    def cli_argv(self, action, operands):
        backend = 'auto' if action == 'mount' and self.reopen else self.backend
        options = [] if backend == 'auto' else ['--method', backend]
        return [self.cli, action, *options, *map(str, operands)]

    def session_remains(self):
        return self.vault is not None and bool(case_sessions(self.vault, self.point))

    def native_session_matches(self, session, mount, system):
        return (session['backend'] == self.backend and session['source'] == str(self.vault)
                and session['mountpoint'] == str(self.point) and session['readonly'] is False
                and session['source_identity'] == {name: self.cipher[name] for name in ('device', 'inode')}
                and session['mounted_directory'] == {name: mount['root'][name] for name in ('device', 'inode')}
                and registered_native_mount_matches(session['mount_identity'], mount, system))

    def backing_request(self, action):
        return {'schema': 1, 'action': action, 'transaction': self.transaction, 'lock': self.owner}

    def backing_action(self, action, label, *, cleanup=False):
        argv = [self.sudo, '-n', '--', self.admin, '-I', '-S', '-B', '-c', self.program]
        command = self.case.cleanup_operation if cleanup else self.case.operation
        result = command(label, argv, self.case.work, self.environment, timeout_seconds=150,
                         control_input=json_bytes(self.backing_request(action)))
        report = load_json(bounded_regular_file(result['log'], 65536))
        self.case.add_evidence(label + '-observation', report)
        if (result['status'] != 'completed' or result['exit'] != 0 or self.case.retained
                or report.get('transaction') != self.transaction):
            raise ValueError(f'Plain {self.filesystem} {action} did not complete for the assigned fixture')
        return report

    def terminal(self, label, action, operands, secret):
        command = self.cli_argv(action, operands)
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        mode = self.case.recipe['parameters'].get('terminal_input')
        result = self.case.private_terminal_operation(label, command, self.case.work, self.environment, self.inputs,
                                                      prompts, [secret] * len(prompts), timeout_seconds=150, credential_mode=mode)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def close_argv(self):
        return self.cli_argv('unmount', [self.point])

    def duplicate_mountpoint(self):
        return self.case.work / 'duplicate-mount'

    def original_duplicate_mount(self, other, native):
        return self.observe_mount() == native

    def prepare_mountpoint(self):
        if 'payload' in self.backing:
            expected = {'path': str(self.point.parent), **mount_root_metadata(self.point.parent.lstat())}
            if self.backing['payload'] != expected:
                raise ValueError('Preferences mount parent differs from its native fixture')
        else:
            self.point.parent.mkdir(mode=0o700)
        self.point.mkdir(mode=0o700)

    def payload_request(self, phase, mount):
        request = {'schema': 1, 'phase': phase, 'mount': mount, 'work': str(self.case.work)}
        if self.compiled is not None:
            request.update(backend=self.backend, compiled=self.compiled)
        return request

    def payload(self, phase, mount):
        tools = self.inputs.tools_archive
        if tools is None or sha256_file(tools) != self.inputs.tools_sha256:
            raise ValueError('Preferences worker differs from the frozen suite archive')
        program = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
                   'from lurker_lab.suites.directories.directory_preferences import main;raise SystemExit(main())')
        argv = [self.inputs.tools['python'], '-I', '-S', '-B', '-c', program, str(tools)]
        request = self.payload_request(phase, mount)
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

    def create_vault(self, secret):
        case = self.case
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.terminal('create', 'create', [self.vault], secret)
        self.cipher = mount_root_metadata(self.vault.lstat())
        case.check('ciphertext-directory-owned', stat.S_ISDIR(self.cipher['mode']) and self.cipher['uid'] == self.identity.uid
                   and self.cipher['device'] == self.backing['directory']['device'])
        self.prepare_mountpoint()

    def exercise(self, secret, *, after_first_payload=None, after_first_close=None):
        case = self.case
        self.create_vault(secret)
        for phase in PHASES:
            self.terminal(phase, 'mount', [self.vault, self.point], secret)
            try:
                native = self.observe_mount()
                case.add_evidence(phase + '-native-mount', native)
                backing_matches = self.backing_action('observe', phase + '-backing') == self.backing
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(phase + '-mount-error', {'problem': str(error)})
                backing_matches = False
            case.check(phase + '-mount-identified', backing_matches)
            self.payload(phase, native)
            if phase == 'first' and after_first_payload is not None:
                after_first_payload(secret, native)
            try:
                volume_matches = self.observe_mount() == native
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(phase + '-close-mount-error', {'problem': str(error)})
                volume_matches = False
            case.check(phase + '-volume-before-close', volume_matches)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-detached', not os.path.ismount(self.point) and not self.session_remains())
            if phase == 'first' and after_first_close is not None:
                after_first_close(secret)

    def exercise_credentials(self):
        case = self.case
        secret = credential_entry_secret()
        self.create_vault(secret)
        underlay = mount_root_metadata(self.point.lstat())
        self.terminal('credential-open', 'mount', [self.vault, self.point], secret)
        try:
            native = self.observe_mount()
            case.add_evidence('credential-open-native-mount', native)
            bound = self.backing_action('observe', 'credential-open-backing') == self.backing
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('credential-open-mount-error', {'problem': str(error)})
            bound = False
        case.check('credential-open-mount-identified', bound)
        try:
            same = self.observe_mount() == native
        except (OSError, ValueError, TypeError, KeyError):
            same = False
        case.check('credential-open-volume-before-close', same)
        case.command('credential-open-close-exit', self.close_argv(), case.work, self.environment)
        case.check('credential-open-detached', not os.path.ismount(self.point) and not self.session_remains()
                   and mount_root_metadata(self.point.lstat()) == underlay)

        def released(_name):
            return (not self.session_remains() and mount_root_metadata(self.point.lstat()) == underlay
                    and mount_root_metadata(self.vault.lstat()) == self.cipher)

        credential_refusals(self, self.vault, self.point, secret, self.cli_argv, released)

    def exercise_destination_refusal(self):
        case = self.case
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.vault.mkdir(mode=0o700)
        target = self.vault / 'protected-content'
        sentinel = b'Lurker V07 protected directory contents\n'
        atomic_bytes(target, sentinel)
        before = {'directory': object_snapshot(self.vault), 'file': object_snapshot(target)}
        directory, entry = before['directory'], before['file']
        case.check('fixture-ready', directory.get('valid') is True and entry.get('valid') is True
                   and directory.get('kind') == 'directory' and directory.get('entries') == 1
                   and entry.get('kind') == 'regular' and entry.get('links') == 1 and entry.get('bytes') == len(sentinel)
                   and all(item['uid'] == self.identity.uid and item['gid'] == os.getgid()
                           and item['device'] == self.backing['directory']['device'] for item in before.values())
                   and directory['mode'] == 0o40700 and entry['mode'] == 0o100600)
        argv = self.cli_argv('create', [self.vault])
        prompts = case.recipe['parameters'].get('refusal_prompts', [])
        credential = secrets.token_urlsafe(24).encode('ascii') if prompts else None
        result = case.private_terminal_operation('refuse', argv, case.work, self.environment, self.inputs,
                                                 prompts, [credential] * len(prompts), timeout_seconds=60)
        terminal_check(case, 'refuse-terminal-protocol', result)
        case.check('refuse-exit', result['exit'])
        case.check('refuse-diagnostic', result['diagnostics'].get('existing-destination') is True)
        after = {'directory': object_snapshot(self.vault), 'file': object_snapshot(target)}
        case.add_evidence('destination-identity', {'before': before, 'after': after})
        # UFS2 can advance ctime after the sentinel read settles. The refused
        # operation must preserve the original identity, mode, and contents.
        unchanged = all(same_protected_object(original, after[name]) for name, original in before.items())
        case.check('destination-unchanged', unchanged and self.backing_action('observe', 'refusal-backing') == self.backing)
        case.check('no-active-create-session', not self.session_remains() and not os.path.ismount(self.point))

    def exercise_create_profile(self, secret):
        self.create_vault(secret)
        try:
            profile = read_directory_profile(self.vault, self.cipher, self.backing['directory'], self.backend)
        except (OSError, ValueError, TypeError, KeyError) as error:
            profile = {'error_type': type(error).__name__, 'problem': str(error) if isinstance(error, ValueError) else 'native-read'}
        self.case.add_evidence('directory-create-profile', profile)
        self.case.check('native-create-profile-match', profile.get('format') == self.backend)
        self.case.check('created-vault-closed', not os.path.ismount(self.point) and not self.session_remains()
                        and self.backing_action('observe', 'profile-backing') == self.backing)

    def wrong_passphrase(self, correct):
        case = self.case
        underlay = mount_root_metadata(self.point.lstat())
        _, before = capture_storage(case, self.inputs, self.identity, self.environment, 'wrong-storage-before')
        case.check('wrong-inventory-readable', before.get('valid') is True)
        argv = self.cli_argv('mount', [self.vault, self.point])
        wrong = (b'X' if correct[:1] != b'X' else b'Y') + correct[1:]
        result = case.private_terminal_operation('wrong', argv, case.work, self.environment, self.inputs,
                                                 ['Passphrase: '], [wrong], timeout_seconds=120)
        terminal_check(case, 'wrong-terminal-protocol', result)
        case.check('wrong-exit', result['exit'])
        try:
            same = (not os.path.ismount(self.point) and mount_root_metadata(self.point.lstat()) == underlay
                    and mount_root_metadata(self.vault.lstat()) == self.cipher
                    and self.backing_action('observe', 'wrong-backing') == self.backing)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('wrong-source-error', {'problem': str(error)})
            same = False
        case.check('wrong-source-unchanged', same)
        _, after = capture_storage(case, self.inputs, self.identity, self.environment, 'wrong-storage-after')
        case.check('wrong-native-resources-absent', self.storage_restored(before, after) and not self.session_remains())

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
            if self.session_remains():
                return retired, stable
            retired = self.backing_action('retire', 'preferences-retire-backing', cleanup=True)['status'] == 'retired'
            _, after = capture_storage(case, self.inputs, self.identity, self.environment, 'preferences-storage-after', cleanup=True)
            stable = self.storage_restored(before, after) and not case.retained
            return retired, stable
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('preferences-cleanup-error', {'problem': str(error)})
            return retired, stable

    def prepare_backing(self):
        case = self.case
        case.cleanup = 'unknown'
        try:
            self.backing = self.backing_action('prepare', 'preferences-prepare-backing')
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('preferences-prepare-error', {'problem': str(error)})
            case.check(f'plain-{self.filesystem}-backing', False)
        if self.backing['status'] == 'blocked':
            case.cleanup = 'not-needed'
            if (case.recipe['fixture'] == 'assigned-gpt-partition'
                    and self.backing.get('capability') == 'verified-idle-dragonfly-gpt-partition'):
                case.block('device', self.backing)
            case.block('setup', {'capability': 'case-storage-capacity', **self.backing})
        case.check(f'plain-{self.filesystem}-backing', self.backing['status'] == 'ready')

    def finish_cleanup(self, before):
        case = self.case
        retired, stable = self.cleanup(before)
        clean = retired and stable and cleanup_private_trees(case, self.private_trees)['clean'] is True
        case.cleanup = 'clean' if clean else 'retained'
        if not clean:
            case.retained.append({'kind': f'{self.identity.host_id}-preferences-backing', 'transaction': self.transaction, 'reason': 'protocol'})
        return retired, stable

    def run(self):
        case = self.case
        _, before = capture_storage(case, self.inputs, self.identity, self.environment, 'preferences-storage-before')
        if before.get('valid') is not True:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', True)
        try:
            self.prepare_backing()
            if case.recipe['id'] == 'R07':
                self.exercise_credentials()
            elif case.recipe['id'] == 'V07':
                self.exercise_destination_refusal()
            elif case.recipe['id'] == 'V09':
                self.exercise_create_profile(secrets.token_urlsafe(24).encode('ascii'))
            elif case.recipe['id'] == 'V04':
                self.exercise(secrets.token_urlsafe(24).encode('ascii'), after_first_close=self.wrong_passphrase)
            elif case.recipe['id'] == 'V05':
                self.exercise(secrets.token_urlsafe(24).encode('ascii'),
                              after_first_payload=lambda secret, native: exercise_duplicate_opens(self, secret, native))
            elif case.recipe['id'] == 'V06':
                self.exercise(secrets.token_urlsafe(24).encode('ascii'),
                              after_first_payload=lambda _secret, native: exercise_busy_close(self, native))
            elif case.recipe['id'] in {'V02', 'Y04'} and self.identity.system != 'Linux':
                from lurker_lab.suites.bsd.bsd_directory_lifecycle import exercise_bsd_directory_lifecycle
                exercise_bsd_directory_lifecycle(self, secrets.token_urlsafe(24).encode('ascii'))
            else:
                self.exercise(secrets.token_urlsafe(24).encode('ascii'))
        finally:
            if case.cleanup != 'not-needed':
                retired, stable = self.finish_cleanup(before)
        case.check(f'plain-{self.filesystem}-retired', retired)
        case.check('native-inventory-restored', stable)
        case.check('cleanup-complete', case.cleanup == 'clean')
