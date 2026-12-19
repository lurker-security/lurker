"""Installed Linux L02 mode matrix, independent of product discovery."""

from contextlib import ExitStack
import fcntl
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import secrets
import uuid

from lurker_lab.common.linux_process_birth import linux_proc_bytes, linux_process_stat
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.directories.directory_payload import directory_payload_actions
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.mounted_identity import MountGuard, linux_mount_identity
from lurker_lab.suites.storage.mounted_namespace import run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, run_payload_phase
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_cli_frontend import linux_installed_lease_tools
from lurker_lab.suites.storage.storage_prompts import linux_prompt_context, storage_prompt_sequence
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header
from .linux_create_policy import no_private_sessions
from .linux_cross_mode_control import mount_at, prove_kernel_backing
from .linux_directory_access import observe_unrelated_directory_access
from .linux_loop_identity import storage_source_record
from .linux_luks1_profile import read_luks1_profile
from .linux_luks2_profile import read_luks2_profile
from .linux_plain_btrfs import plain_tool
from .linux_state import storage_restored
from .linux_tcrypt_profile import MissingHeaderObserver, verified_tcrypt_header
from .linux_process_fds import linux_fdinfo
from .linux_process_identity import decode_linux_process_status
from .linux_userspace_file import PHASES, UserspaceFile, decode_raw_btrfs
from .opensuse_ufs2_access import unrelated_access_denied


# Add hosts per version only after independent stock sector interoperability.
# Missing tools or discovery answers must never shrink this expected matrix.
USER_LUKS_HOSTS = {'luks1': frozenset(), 'luks2': frozenset()}
PRIVILEGED, USER = 'privileged', 'unprivileged'


def mode_pairs(host, method):
    if host not in LINUX or method not in ('veracrypt', 'luks1', 'luks2'):
        raise ValueError('L02 requires a Linux file method')
    modes = (PRIVILEGED, USER) if method == 'veracrypt' or host in USER_LUKS_HOSTS[method] else (PRIVILEGED,)
    return [(first,) if first == second else (first, second) for first, second in product(modes, repeat=2)]


def lifecycle_recipe(host, method, modes, cipher, credential, *, refusal=False):
    pairs = mode_pairs(host, method)
    if (modes not in pairs or cipher not in ('aes', 'serpent', 'twofish')
            or credential not in ('keyfile', 'passphrase')
            or refusal and (len(pairs) != 1 or cipher != 'aes' or credential != 'keyfile')):
        raise ValueError('Unscheduled L02 profile')
    variant = 'refuse-unprivileged' if refusal else '-to-'.join(modes)
    privilege = 'login-user' if modes == (USER,) else 'mixed'
    key = f'{host}/L02/{method}/btrfs/container/file/{privilege}/cli/{credential}/{cipher}/{variant}'
    case_key(key)
    params = {'backend': method, 'filesystem': 'btrfs', 'source': 'regular-file', 'modes': list(modes),
              'cipher': cipher, 'credential': credential, 'expected_refusal': refusal}
    checks = [assertion('installed-artifact-match')]
    if refusal:
        params['private_diagnostics'] = {
            'refuse-' + action: {'unqualified': f'Unprivileged {method} requires a qualified Linux sector provider.'}
            for action in ('create', 'open', 'mount')}
    else:
        params['inputs'] = storage_sources()
        checks.append(assertion('pinned-inputs-match'))
    if method == 'veracrypt':
        params['terminal_input'] = PASSPHRASE_ENTRY
        # Match only frozen public literals. Do not log native terminal text.
        params['private_diagnostics'] = {
            'create': {
                'publication-busy': {'line': 'lurker: New container is still in use.'},
                'publication-changed': {'line': 'lurker: New container changed before publication.'},
                'stage-retained': 'Container staging retained for recovery',
                'crypto-failed': 'lurker-veracrypt failed:',
                'fuse-denied': 'fusermount3: mount failed: Permission denied',
                'formatter-failed': 'mkfs.btrfs failed:',
                'filesystem-start-failed': 'Userspace filesystem did not start:',
                'unmount-failed': 'fusermount3 failed:',
                'shutdown-unconfirmed': 'The filesystem did not confirm a clean shutdown.',
                'source-busy': 'Container is already in use or another operation is starting.',
                'root-sync': 'Failed to sync new filesystem root',
                'root-protection': 'Failed to protect new filesystem root',
            },
            'tcrypt-profile': {
                'veracrypt': 'VERACRYPT header information for ',
                'flags': 'Flags:',
                'sector-size': 'Sector size:',
                'offset': 'MK offset:',
                'volume-size': 'Volume size:',
                'bytes-unit': '[bytes]',
                'pbkdf': 'PBKDF2 hash:',
                'cipher': 'Cipher chain:',
                'mode': 'Cipher mode:',
                'key-bits': 'MK bits:',
            },
        }
    elif USER in modes:
        # Retain booleans for fixed public errors only. Neither the native
        # transcript nor the length of a diagnostic identifies a failed step.
        failures = {
            'worker-identity': 'Cannot identify the LUKS worker.',
            'mount-bind': 'LUKS worker failed to bind its private mount.',
            'worker-refused': 'LUKS provider refused the source, protection policy or credential.',
            'mount-changed': 'LUKS raw mount changed during unlock.',
            'view-unavailable': 'LUKS view unavailable.',
            'startup-timeout': 'LUKS startup timed out.',
            'unverified-mount': 'Unidentified mount after failed LUKS startup. Session retained.',
        }
        params['private_diagnostics'] = {}
        for phase, mode in zip(('create', *PHASES), (modes[0], modes[0], modes[-1], modes[0]), strict=True):
            if mode == USER:
                messages = failures.copy()
                if phase == 'create':
                    messages.update({
                        'format-failed': 'Login-user LUKS formatting failed.',
                        'profile-mismatch': 'The recorded LUKS profile differs from the requested costs or geometry.',
                        'publication-busy': 'New container is still in use.',
                    })
                params['private_diagnostics'][phase] = {
                    key: {'line': 'lurker: ' + message} for key, message in messages.items()
                }
    checks.append(assertion('native-inventory-readable'))
    if refusal:
        checks.append(assertion('refuse-create'))
    checks.extend([assertion('create-terminal-protocol'), assertion('create-exit', 0),
                   assertion('created-source-owned'), assertion('closed-header-profile')])
    if refusal:
        checks.extend([assertion('refuse-open'), assertion('refuse-mount')])
    else:
        for phase in PHASES:
            checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                           assertion(phase + '-verified-owner')))
            for action in (phase, 'namespace') if phase == 'write' else (phase,):
                checks.extend(assertion(action + '-' + name) for name in directory_payload_actions(action))
            if phase == 'verify':
                checks.append(assertion('unrelated-access-denied'))
            checks.extend((assertion(phase + '-mismatched-close-refused'), assertion(phase + '-source-stable'),
                           assertion(phase + '-close-exit', 0), assertion(phase + '-resources-released')))
    checks.extend((assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    return {'schema': 1, 'key': key, 'id': 'L02', 'host': host, 'suite': 'platform',
            'operation': 'linux-cross-mode', 'artifact_kind': 'installed', 'timeout_seconds': 1800,
            'requires': [key_for(host, 'B05')], 'fixture': 'private-files', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'release-owned-storage', 'parameters': params, 'assertions': checks}


def lifecycle_recipes(host):
    for method in ('luks1', 'luks2', 'veracrypt'):
        pairs = mode_pairs(host, method)
        for modes, cipher, credential in product(pairs, ('aes', 'serpent', 'twofish'), ('passphrase', 'keyfile')):
            yield lifecycle_recipe(host, method, modes, cipher, credential)
        if len(pairs) == 1:
            yield lifecycle_recipe(host, method, (PRIVILEGED,), 'aes', 'keyfile', refusal=True)


def command(binary, method, mode, action, source, target, *, cipher=None, key=None):
    argv = [binary, action, '--mode', mode, '--method', method]
    if action == 'unmount':
        return [*argv, str(target)]
    if action == 'create':
        argv.extend(['--cipher', cipher])
    if key is not None:
        argv.extend(['--key-file', str(key)])
    argv.append(str(source))
    if action == 'create':
        argv.append('--size=512MiB')
    elif action == 'mount':
        argv.append(str(target))
    return argv


def login_worker(claim, uid, gid):
    """Prove the recorded birth and host credentials without reading worker arguments."""
    pid = claim['pid']
    first = linux_process_stat(pid)
    status = linux_proc_bytes(pid, 'status')
    ids = decode_linux_process_status(status, pid)
    caps = [int(line.split(b':', 1)[1], 16) for line in status.splitlines()
            if line.startswith((b'CapEff:', b'CapPrm:', b'CapAmb:'))]
    last = linux_process_stat(pid)
    if (type(claim['start_time']) is not int or first['start_ticks'] != claim['start_time']
            or first['start_ticks'] != last['start_ticks'] or last['state'] in {'Z', 'X', 'x'}
            or ids['uids'] != [uid] * 4 or ids['gids'] != [gid] * 4 or caps != [0, 0, 0]):
        raise ValueError('Login worker birth or authority differs from the verified session')
    return {'pid': pid, 'start_ticks': first['start_ticks'], **ids, 'capabilities_clear': True}


def login_workers(session, method, uid, gid, mount_id, raw_mount_id):
    expected = {'veracrypt': 'veracrypt4', 'luks1': 'luks1_v1', 'luks2': 'luks2_v1'}[method]
    if (session['version'] != 2 or session['provider'] != expected or session['owner_uid'] != uid
            or session['filesystem_mount_id'] != mount_id or session['raw_mount_id'] != raw_mount_id):
        raise ValueError('New login session provider, owner or mounts differ from the requested operation')
    workers = {'provider': expected, 'filesystem': login_worker(session['process'], uid, gid)}
    if method != 'veracrypt' or session['crypto_process'] is not None:
        workers['crypto'] = login_worker(session['crypto_process'], uid, gid)
        if workers['crypto']['pid'] == workers['filesystem']['pid']:
            raise ValueError('The filesystem and cryptographic workers must be separate')
    return workers


class LoginMounts:
    """Keep FUSE mounts inside one owned login runtime on confined hosts."""

    def __init__(self, parent, case):
        from lurker_lab.common.build_temporary import prepare_temporary
        self.parent = parent
        self.original = self.inspect(parent)
        self.claim = prepare_temporary(temp_root=parent)
        self.base = Path(self.claim['path'])
        case.add_evidence('login-mount-parent', self.claim)
        self.tmp = self.base / 'tmp'
        self.payload = self.base / 'payload'
        self.target = self.payload / 'mount'
        self.runtime = self.tmp / ('lurker-userspace-' + str(os.getuid()))

    @staticmethod
    def inspect(path):
        fd = open_mount_directory(str(path))
        try:
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or st.st_mode != 0o40700:
                raise ValueError('A private login mount directory is required')
            return st.st_dev, st.st_ino
        finally:
            os.close(fd)

    def check(self):
        if (self.inspect(self.parent) != self.original or self.base.parent != self.parent
                or self.inspect(self.base) != (self.claim['device'], self.claim['inode'])
                or self.claim['device'] != self.original[0]):
            raise ValueError('Login mount parent identity changed')

    def initialize(self):
        self.check()
        self.directories = {}
        for path in (self.tmp, self.payload, self.target):
            path.mkdir(mode=0o700)
            self.directories[path] = self.inspect(path)

    def retire(self, operation_fd):
        # Both the ordinary source and operation locks are held by the caller.
        # The unrelated-user traversal check needs an otherwise empty parent.
        self.check()
        if (any(mount_at(p) is not None for p in (self.base, self.payload, self.target, self.tmp, self.runtime))
                or len(self.directories) != 3
                or any(self.inspect(path) != identity for path, identity in self.directories.items())
                or not no_private_sessions(self.tmp)
                or set(self.base.iterdir()) != {self.tmp, self.payload}
                or list(self.payload.iterdir()) != [self.target] or list(self.target.iterdir())):
            raise ValueError('Unreleased or changed login mount fixture')
        lock = self.runtime / 'operation.lock'
        if os.path.lexists(lock):
            if operation_fd is None or not os.path.samestat(os.fstat(operation_fd), lock.lstat()):
                raise ValueError('Changed login mount lock')
            lock.unlink()
        if os.path.lexists(self.runtime):
            self.runtime.rmdir()
        # No recursive deletion of user-runtime trees.
        for path in (self.target, self.payload, self.tmp):
            if self.inspect(path) != self.directories[path]:
                raise ValueError('Changed login mount directory')
            path.rmdir()
        self.check()
        self.base.rmdir()
        if os.path.lexists(self.base):
            raise ValueError('Unresolved login mount fixture')


class Interchange(UserspaceFile):
    """One fixture per direction. Each command restarts the installed CLI."""

    login_mounts = None

    def reserve_mounts(self):
        # Use the same confined mount parent as the independent sector test.
        # Leave credentials, ciphertext and all workload inputs in the case.
        if self.identity.host_id != 'ubuntu' or USER not in self.modes:
            return
        parent = Path('/run/user') / str(self.identity.uid)
        self.login_mounts = LoginMounts(parent, self.case)
        self.login_mounts.initialize()
        self.temporary = self.login_mounts.tmp
        self.runtime = self.login_mounts.runtime
        self.target = self.point = self.login_mounts.target
        self.environment = self.environment | {'XDG_RUNTIME_DIR': str(self.temporary)}
        self.fixture_dirs = (self.fixture_dirs[0], self.target.lstat())

    def released(self, label, *, cleanup=False):
        return (super().released(label, cleanup=cleanup)
                and (self.login_mounts is None or no_private_sessions(self.case.work / 'tmp')))

    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state)
        self.state, self.owner = state, owner
        params = case.recipe['parameters']
        self.modes, self.method, self.cipher = params['modes'], params['backend'], params['cipher']
        if identity.host_id == 'ubuntu' and USER in self.modes:
            try:
                LoginMounts.inspect(Path('/run/user') / str(identity.uid))
            except (OSError, ValueError):
                case.block('setup', {'capability': 'private-login-runtime'})
        self.key = case.work / 'home/credential.bin' if params['credential'] == 'keyfile' else None
        self.active = None
        self.filesystem_uuid = None
        self.initial_headers = self.original_key = None
        # Bind both parent directories before the first product invocation.
        self.fixture_dirs = tuple(p.lstat() for p in (self.source.parent, self.target))
        try:
            self.losetup = plain_tool('losetup')
            if self.method == 'veracrypt':
                self.cryptsetup = plain_tool('cryptsetup')
        except (ValueError, OSError) as error:
            case.block('setup', {'capability': 'native-vault-observer', 'problem': str(error)})

    def argv_for(self, mode, action):
        return command(self.binary, self.method, mode, action, self.source, self.target,
                       cipher=self.cipher, key=self.key)

    def launch(self, phase, mode, secret):
        creating = phase == 'create'
        action = 'create' if creating else 'mount'
        argv = self.argv_for(mode, action)
        prompts, options = [], {}
        if self.key is None:
            if mode == PRIVILEGED:
                profile = {'backend': 'luks' if self.method == 'luks2' else self.method, 'cipher': self.cipher}
                tools = None if creating and self.method == 'veracrypt' else linux_installed_lease_tools(self.state, self.binary)
                context = linux_prompt_context(self.identity.host_id, 'create' if creating else 'open-' + phase,
                                               str(self.source), str(self.target), self.owner, self.original,
                                               lease_tools=tools, create_profile=profile if creating else None,
                                               privileged_method=self.method)
                options['storage_context'] = context
                prompts = storage_prompt_sequence(context)
            else:
                prompts = ['Passphrase: ', 'Confirm passphrase: '] if creating else ['Passphrase: ']
        if self.key is not None and (self.original_key is None or keyfile_snapshot(self.key) != self.original_key):
            raise ValueError('L02 private keyfile changed before dispatch')
        result = self.case.private_terminal_operation(phase, argv, self.case.work, self.environment, self.inputs,
                                                      prompts, [secret] * len(prompts), timeout_seconds=600, **options)
        terminal_check(self.case, phase + '-terminal-protocol', result)
        self.case.check(phase + '-exit', result['exit'])

    def headers(self):
        descriptor = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if storage_source_record(os.fstat(descriptor)) != self.original:
                raise ValueError('L02 source was replaced')
            if self.method == 'veracrypt':
                size = 128 * 1024
                regions = [(0, size), (self.original['bytes'] - size, size)]
                profile = None
            else:
                reader = read_luks1_profile if self.method == 'luks1' else read_luks2_profile
                profile = reader(descriptor, cipher=self.cipher)
                if profile['payload_offset'] > 32 * 1024**2:
                    raise ValueError('Fresh LUKS metadata exceeds the fixture bound')
                regions = [(0, profile['payload_offset'])]
            digests = []
            for offset, length in regions:
                data = os.pread(descriptor, length, offset)
                if len(data) != length:
                    raise ValueError('Truncated header region')
                digests.append(hashlib.sha256(data).digest())
            if self.source_record() != self.original:
                raise ValueError('L02 source identity changed')
            return profile, digests
        finally:
            os.close(descriptor)

    def authenticate_profile(self, secret):
        self.initial_headers = self.headers()
        profile = self.initial_headers[0]
        if self.method == 'veracrypt':
            if self.key is not None and (self.original_key is None or keyfile_snapshot(self.key) != self.original_key):
                return False
            key_args = ['--key-file', str(self.key)] if self.key is not None else []
            argv = [self.cryptsetup, 'tcryptDump', '--veracrypt', '--batch-mode', *key_args, str(self.source)]
            result = self.case.private_terminal_operation(
                'tcrypt-profile', argv, self.case.work, self.environment, self.inputs,
                ['Enter passphrase for ' + str(self.source) + ': '], [b'' if key_args else secret],
                timeout_seconds=120, credential_mode=PASSPHRASE_ENTRY, output_profile='tcrypt-header')
            if (result['status'] != 'completed' or not result['protocol_valid'] or result['exit'] != 0
                    or result['prompts'] != 1 or result['terminal_eof'] is not True or result['retained']
                    or self.key is not None and keyfile_snapshot(self.key) != self.original_key):
                return False
            try:
                profile = verified_tcrypt_header(self.case, result, self.cipher, self.source, self.original,
                                                 secret=secret, key=self.original_key)
            except MissingHeaderObserver:
                if self.initial_headers != self.headers():
                    return False
                raise
            if profile != expected_tcrypt_header(self.cipher):
                return False
        self.case.add_evidence('verified-profile', profile)
        return self.initial_headers == self.headers()

    def released(self, label, *, cleanup=False):
        current = self.inventory(label, cleanup=cleanup)
        restored = (storage_restored(self.initial_inventory, current) and no_private_sessions(self.temporary)
                    and not any(self.target.iterdir())
                    and (not os.path.lexists(self.source) if self.original is None else self.source_record() == self.original))
        if restored:
            # Kernel creation may register an idle loop. User operations must
            # preserve that verified closed inventory without attaching it.
            self.before = current
        return restored

    def raw_uuid(self):
        if self.method == 'veracrypt':
            return self.filesystem()['uuid']
        [session] = self.runtime.glob('volume-*/session.json')
        raw = session.parent / 'raw'
        parent = open_mount_directory(str(raw))
        try:
            mount = linux_mount_identity(str(raw), parent)
            if (mount['mount_id'] != str(self.raw_mount_id) or mount['readonly']
                    or mount['namespace'] != self.before['mount_namespace']):
                raise ValueError('LUKS raw mount differs from its verified FUSE session')
            descriptor = os.open('volume', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                info = os.fstat(descriptor)
                with Path('/proc/self/fdinfo', str(descriptor)).open('rb') as stream:
                    record = linux_fdinfo(stream.read(16385), info.st_ino)
                if (info.st_mode != 0o100600 or info.st_size != self.initial_headers[0]['payload_bytes']
                        or info.st_uid != self.identity.uid or info.st_dev != mount['root']['device']
                        or record['mount_id'] != self.raw_mount_id):
                    raise ValueError('LUKS raw view differs from the closed profile')
                result = decode_raw_btrfs(os.pread(descriptor, 4096, 65536), info.st_size)
                if (not os.path.samestat(info, os.stat('volume', dir_fd=parent, follow_symlinks=False))
                        or linux_mount_identity(str(raw), parent) != mount):
                    raise ValueError('LUKS raw view changed during inspection')
                return result['uuid']
            finally:
                os.close(descriptor)
        finally:
            os.close(parent)

    def observe_mode(self, label, mode, *, cleanup=False):
        row = mount_at(self.target)
        if row is None or not {'nosuid', 'nodev'} <= set(row[4]):
            raise ValueError('Missing or unconstrained L02 data mount')
        if mode == USER:
            mount = self.observe(label, cleanup=cleanup)
            provider = 'lurker-veracrypt' if self.method == 'veracrypt' else 'lurker-luks'
            [session] = self.runtime.glob('volume-*/session.json')
            descriptor = os.open(session, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, 'rb') as stream:
                workers = login_workers(json.loads(stream.read(65536)), self.method, self.identity.uid, os.getgid(),
                                        row[0], self.raw_mount_id)
            binding = {'raw_mount_id': self.raw_mount_id, 'workers': workers}
            filesystem_uuid = self.raw_uuid()
        else:
            inspect = self.case.cleanup_operation if cleanup else self.case.operation
            argv = [self.sudo, '-n', '--', self.losetup, '--list', '--json', '--output',
                    'NAME,BACK-INO,BACK-MAJ:MIN,OFFSET,RO', '--associated', str(self.source)]
            result = inspect(label + '-loop', argv, self.case.work, self.environment, timeout_seconds=30)
            if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
                raise ValueError('L02 loop observation failed')
            with Path(result['log']).open('rb') as stream:
                loops = json.loads(stream.read(16384))['loopdevices']
            descriptor = open_mount_directory(str(self.target))
            try:
                mount = linux_mount_identity(str(self.target), descriptor)
                if mount['filesystem'] != 'btrfs':
                    raise ValueError('Unexpected privileged filesystem')
                info = bytearray(1024)
                fcntl.ioctl(descriptor, 0x8400941f, info, True)  # BTRFS_IOC_FS_INFO
                filesystem_uuid = str(uuid.UUID(bytes=bytes(info[16:32])))
                binding = prove_kernel_backing(self.source.lstat(), row, loops, btrfs_uuid=filesystem_uuid)
            finally:
                os.close(descriptor)
            if (not no_private_sessions(self.temporary) or mount['mount_id'] != str(row[0])
                    or mount['namespace'] != self.before['mount_namespace'] or mount['readonly']
                    or mount['filesystem'] != 'btrfs' or mount['source'] != row[3]):
                raise ValueError('Native mount differs from the expected mapper')
            provider = 'cryptsetup-tcrypt' if self.method == 'veracrypt' else 'cryptsetup'
        if self.filesystem_uuid is not None and self.filesystem_uuid != filesystem_uuid:
            raise ValueError('Btrfs UUID changed between opens')
        self.filesystem_uuid = filesystem_uuid
        root = mount['root']
        if (self.source_record() != self.original
                or (root['uid'], root['gid'], root['mode']) != (self.identity.uid, os.getgid(), 0o40700)):
            raise ValueError('Source or mounted root no longer belongs to the login account')
        record = {'requested_mode': mode, 'effective_mode': mode, 'expected_provider': provider,
                  'native_binding': binding, 'mount': mount, 'options': row[4], 'filesystem_uuid': filesystem_uuid}
        self.case.add_evidence(label + '-ownership', record)
        return record

    def workload(self, phase, mount):
        inputs = load_payload_inputs(str(self.case.work / 'storage-inputs'))
        journal = self.case.work / ('mounted-' + phase)
        with MountGuard(str(self.target), mount, self.identity.uid) as guard:
            try:
                receipt = (run_namespace_phase(guard, inputs, 'write', journal) if phase == 'namespace'
                           else run_payload_phase(guard, inputs, phase, journal))
            except PayloadFailure as error:
                receipt = error.receipt
        self.case.add_evidence(phase + '-receipt', receipt)
        for name, entry in zip(directory_payload_actions(phase), receipt['actions'], strict=True):
            self.case.check(phase + '-' + name, entry['id'] == name and entry['status'] == 'PASS'
                            and entry['mount_before'] == entry['mount_after'] == mount)

    def refusal(self, action):
        label = 'refuse-' + action
        argv = command(self.binary, self.method, USER, action, self.source, self.target, cipher=self.cipher)
        before = None if action == 'create' else self.hash()
        result = self.case.private_operation(label, argv, self.case.work, self.environment, self.inputs, timeout_seconds=60)
        self.case.check(label, result['status'] == 'completed' and result['protocol_valid']
                        and type(result['exit']) is int and result['exit'] > 0
                        and result['diagnostics'] == {'unqualified': True}
                        and self.released(label + '-closed')
                        and (before is None or self.hash() == before))

    def exercise(self):
        case = self.case
        refusal = case.recipe['parameters']['expected_refusal']
        if refusal:
            self.refusal('create')
        secret = None
        if self.key is not None:
            atomic_bytes(self.key, b'\0\n' + secrets.token_bytes(30))
            self.original_key = keyfile_snapshot(self.key)
        else:
            secret = secrets.token_urlsafe(24).encode('ascii')
        self.launch('create', self.modes[0], secret)
        self.original = self.source_record()
        case.check('created-source-owned', self.released('created-closed'))
        case.check('closed-header-profile', self.authenticate_profile(secret))
        if refusal:
            self.refusal('open')
            self.refusal('mount')
            return
        for phase, mode in zip(PHASES, (self.modes[0], self.modes[-1], self.modes[0]), strict=True):
            self.launch(phase, mode, secret)
            self.active = self.observe_mode(phase, mode)
            case.check(phase + '-verified-owner', True)
            mount = self.active['mount']
            self.workload(phase, mount)
            if phase == 'write':
                self.workload('namespace', mount)
            if phase == 'verify':
                observed = observe_unrelated_directory_access(self, self.account)
                case.add_evidence('unrelated-account', observed)
                case.check('unrelated-access-denied', unrelated_access_denied(
                    observed, self.account, mount, self.identity.uid, os.getgid()))
            opposite = PRIVILEGED if mode == USER else USER
            result = case.private_operation(phase + '-mismatch', self.argv_for(opposite, 'unmount'),
                                            case.work, self.environment, self.inputs, timeout_seconds=60)
            case.check(phase + '-mismatched-close-refused', result['status'] == 'completed' and result['protocol_valid']
                       and type(result['exit']) is int and result['exit'] > 0)
            case.check(phase + '-source-stable', self.observe_mode(phase + '-before-close', mode) == self.active)
            case.command(phase + '-close-exit', self.argv_for(mode, 'unmount'), case.work, self.environment)
            self.active = None
            case.check(phase + '-resources-released', self.released(phase + '-closed')
                       and self.initial_headers == self.headers())

    def failed_creation_closed(self):
        """Allow disposal only before any payload operation, with a known outcome."""
        case = self.case
        if case.status != 'FAIL' or case.reason != 'assertion' or not case.steps:
            return False
        last = case.steps[-1]
        if last['status'] != 'FAIL' or last['id'] not in {'create-exit', 'closed-header-profile'}:
            return False
        if last['id'] == 'create-exit':
            if type(last['observed']) is not int or last['observed'] <= 0 or self.original is not None:
                return False
            expected = []
        else:
            if self.original is None or self.initial_headers is None or self.headers() != self.initial_headers:
                return False
            expected = [self.source]
        if self.key is not None and (self.original_key is None or keyfile_snapshot(self.key) != self.original_key):
            return False
        # An unpublished staging directory may contain recovery data. Never
        # treat empty native inventory alone as permission to discard it.
        for path, initial in zip((self.source.parent, self.target), self.fixture_dirs, strict=True):
            current = path.lstat()
            if (not os.path.samestat(initial, current) or current.st_mode != 0o40700
                    or current.st_uid != self.identity.uid):
                return False
        return list(self.source.parent.iterdir()) == expected

    def cleanup(self):
        if self.case.retained:
            return {'clean': False, 'problem': 'retained-command'}
        if mount_at(self.target) is not None:
            if self.active is None:
                return {'clean': False, 'problem': 'unverified-mount'}
            mode = self.active['requested_mode']
            if self.observe_mode('cleanup-owned', mode, cleanup=True) != self.active:
                return {'clean': False, 'problem': 'changed-mount'}
            closed = self.case.cleanup_operation('release', self.argv_for(mode, 'unmount'), self.case.work,
                                                 self.environment, timeout_seconds=120)
            if closed['status'] != 'completed' or closed['exit'] != 0:
                return {'clean': False, 'problem': 'unverified-close'}
        if not self.released('cleanup-closed', cleanup=True) or self.case.retained:
            return {'clean': False, 'problem': 'unverified-release'}
        passed = self.case.status == 'PASS'
        if passed and self.login_mounts is None:
            return cleanup_private_trees(self.case)
        if passed or self.failed_creation_closed():
            # A detached worker can outlive the last visible mount. Hold the
            # operation and source locks through disposal of the owned fixture.
            with ExitStack() as locks:
                operation_fd = None
                for path in (self.runtime / 'operation.lock', self.source):
                    if not os.path.lexists(path):
                        continue
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    locks.callback(os.close, fd)
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        return {'clean': False, 'problem': 'fixture-locked'}
                    if not os.path.samestat(os.fstat(fd), path.lstat()):
                        return {'clean': False, 'problem': 'identity-changed'}
                    if path == self.runtime / 'operation.lock':
                        operation_fd = fd
                if passed or self.failed_creation_closed():
                    if self.login_mounts is not None:
                        self.login_mounts.retire(operation_fd)
                    return cleanup_private_trees(self.case)
        return {'clean': False, 'problem': 'preserved-failed-fixture'}


def exercise_lifecycle(case, inputs, identity, state, archive, owner):
    params = case.recipe['parameters']
    expected = lifecycle_recipe(identity.host_id, params['backend'], tuple(params['modes']), params['cipher'],
                                params['credential'], refusal=params['expected_refusal'])
    if (case.recipe != expected or case.planned['key'] != expected['key']
            or not isinstance(owner, dict) or owner['uid'] != identity.uid
            or owner['host_id'] != identity.host_id or owner['machine'] != identity.machine or owner['boot'] != identity.boot):
        raise ValueError('L02 requires its frozen recipe and original Linux host lock')
    lifecycle = Interchange(case, inputs, identity, state, owner)
    if not params['expected_refusal']:
        prepare_storage_case_inputs(case, archive)
    lifecycle.initial_inventory = lifecycle.before = lifecycle.inventory('before')
    if lifecycle.before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('native-inventory-readable', True)
    case.cleanup = 'unknown'
    missing_observer = False
    try:
        lifecycle.reserve_mounts()
        lifecycle.exercise()
        match = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', match)
        case.check('installed-source-unchanged', match.get('bytes_match') is True and match.get('admin_owned') is True)
    except MissingHeaderObserver:
        missing_observer = True
    except (OSError, ValueError, KeyError, TypeError) as error:
        case.add_evidence('interchange-error', {'error_type': type(error).__name__, 'errno': getattr(error, 'errno', None)})
        case.check(case.recipe['assertions'][len(case.steps)]['id'], False)
    finally:
        try:
            cleanup = lifecycle.cleanup()
        except (OSError, ValueError, KeyError, TypeError):
            cleanup = {'clean': False, 'problem': 'unverified-ownership'}
        case.add_evidence('interchange-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'retained'
        if not cleanup['clean'] and not case.retained:
            case.retained.append({'kind': 'cross-mode-fixture', 'operation': str(case.work), 'reason': 'protocol'})
    if missing_observer:
        if not cleanup['clean']:
            case.check('closed-header-profile', False)
        case.block('setup', {'capability': 'compact-tcrypt-dump-libgcrypt-xts'})
    case.check('cleanup-complete', cleanup['clean'])
