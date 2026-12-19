"""Verify refusal cases on an installed login-user VeraCrypt vault."""

import hashlib
import os
from pathlib import Path
import platform
import secrets
import shutil

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from .linux_create_policy import no_private_sessions
from .linux_login_mounts import LoginMounts
from .linux_cross_mode_control import mount_at, prove_login_backing
from .linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import MountGuard, linux_mount_identity
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_source_digest import storage_fixture_image_hash


OPERATION = 'linux-userspace-veracrypt-refusal'
PAYLOAD = b'Lurker V04 login-user VeraCrypt proof.\n'
OUTPUT = 'proof.txt'
IMAGE_BYTES = 512 * 1024**2
DUPLICATES = ('duplicate-original', 'duplicate-hardlink')
FUSE_FILESYSTEM_NAMES = {'ntfs': 'ntfs3', 'fat32': 'vfat'}


def linux_userspace_veracrypt_recipe(host, identifier='V04'):
    if host not in LINUX or identifier not in {'V04', 'V05', 'V06'}:
        raise ValueError('Login-user VeraCrypt refusal requires a Linux host')
    diagnostic = {'wrong': {'passphrase': 'Incorrect password.',
                            'passphrase-or-format': 'Incorrect password or not a VeraCrypt volume'}}
    if identifier == 'V05':
        diagnostic = {label: {'active-session': 'Container has an active userspace session.'} for label in DUPLICATES}
    elif identifier == 'V06':
        diagnostic = {'busy': {'fuse-close': 'fusermount3 failed:', 'device-busy': 'Device or resource busy'}}
    checks = [assertion('installed-artifact-match'), assertion('native-inventory-readable'),
              assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('created-source-owned')]
    for phase in ('write', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-native-mount-match'), assertion(phase + '-payload-match')))
        if phase == 'write' and identifier == 'V05':
            checks.append(assertion('duplicate-fixture-ready'))
            for label in DUPLICATES:
                checks.extend(assertion(label + suffix) for suffix in ('-terminal-protocol', '-refused', '-source-stable'))
            checks.append(assertion('duplicate-leaves-retired'))
        elif phase == 'write' and identifier == 'V06':
            checks.extend(assertion(name) for name in ('busy-consumer-admitted', 'busy-terminal-protocol', 'busy-close-refused',
                                                        'busy-source-stable', 'busy-consumer-released'))
        checks.extend((assertion(phase + '-close-exit', 0), assertion(phase + '-resources-released')))
        if phase == 'write' and identifier == 'V04':
            checks.extend(assertion(name) for name in ('wrong-terminal-protocol', 'wrong-credential-refused',
                                                        'wrong-resources-absent', 'wrong-ciphertext-unchanged'))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'id': identifier, 'host': host, 'suite': 'storage', 'operation': OPERATION,
            'key': f'{host}/{identifier}/veracrypt/btrfs/inner/file/login-user/cli/passphrase/aes/default',
            'artifact_kind': 'installed', 'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise',
            'cleanup': 'release-owned-storage',
            'parameters': {'private_diagnostics': diagnostic}, 'assertions': checks}


class UserspaceVeraCrypt:
    filesystem_name = 'btrfs'
    login_mounts = None

    def reserve_mounts(self):
        # Leave encrypted bytes and keys on the assigned storage. Only FUSE
        # mountpoints and transient session state need the login runtime.
        if self.identity.host_id != 'ubuntu':
            return
        parent = Path('/run/user') / str(self.identity.uid)
        try:
            LoginMounts.inspect(parent)
        except (OSError, ValueError):
            self.case.block('setup', {'capability': 'private-login-runtime'})
        self.login_mounts = LoginMounts(parent, self.case)
        self.login_mounts.initialize()
        self.temporary = self.login_mounts.tmp
        self.runtime = self.login_mounts.runtime
        self.target = self.point = self.login_mounts.target
        # Use the product's ordinary TMPDIR fallback. The frozen command
        # environment excludes inherited XDG session state.
        self.environment = self.environment | {'TMPDIR': str(self.temporary)}

    def __init__(self, case, inputs, identity, state):
        self.case, self.inputs, self.identity = case, inputs, identity
        self.binary = installed_candidate(case, state)
        self.environment = private_environment(case, inputs)
        self.temporary = Path(self.environment['TMPDIR'])
        self.runtime = self.temporary / f'lurker-userspace-{identity.uid}'
        self.source = case.work / 'payload/image'
        self.target = self.source.with_name('mount')
        self.source.parent.mkdir(mode=0o700)
        self.target.mkdir(mode=0o700)
        self.original = None

    def inventory(self, label, *, cleanup=False):
        return capture_storage(self.case, self.inputs, self.identity, self.environment, label, cleanup=cleanup)[1]

    def released(self, label, *, cleanup=False):
        return (self.inventory(label, cleanup=cleanup) == self.before and no_private_sessions(self.temporary)
                and (self.login_mounts is None or no_private_sessions(self.case.work / 'tmp')))

    def argv(self, action, operands):
        return [self.binary, action, '--method', 'veracrypt', *map(str, operands)]

    def terminal(self, label, action, operands, secret):
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        result = self.case.private_terminal_operation(label, self.argv(action, operands), self.case.work,
                                                      self.environment, self.inputs, prompts, [secret] * len(prompts),
                                                      timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        return result

    def source_record(self, *, links=1):
        value = storage_source_record(self.source.lstat())
        if (value['uid'], value['gid'], value['mode'], value['links'], value['bytes']) != (
                self.identity.uid, os.getgid(), 0o100600, links, IMAGE_BYTES):
            raise ValueError('The VeraCrypt case requires its original private regular file')
        return value

    def observe(self, label, *, cleanup=False, alias=None):
        current = self.inventory(label + '-inventory', cleanup=cleanup)
        row = mount_at(self.target)
        links = 1 if alias is None else 2
        source_record = self.source_record(links=links)
        if (self.original is None or source_record != (self.original | {'links': links})
                or alias is not None and storage_source_record(alias.lstat()) != source_record
                or row is None or not current.get('valid')
                or current['devices'] != self.before['devices']):
            raise ValueError('VeraCrypt source, mount or native device inventory changed')
        sessions = list(self.runtime.glob('volume-*/session.json'))
        for path in sessions:
            for private in (self.runtime, path.parent, path):
                info = private.lstat()
                mode = 0o100600 if private == path else 0o40700
                if info.st_uid != self.identity.uid or info.st_mode != mode:
                    raise ValueError('VeraCrypt session is outside the private login-user runtime')
        source = self.original['device'], self.original['inode']
        native_filesystem = FUSE_FILESYSTEM_NAMES.get(self.filesystem_name, self.filesystem_name)
        reference = prove_login_backing(self.source, source, self.target, row, sessions, (), filesystem=native_filesystem)
        opened = {reference[0], reference[1]}
        if [item for item in current['mounts'] if item['id'] not in opened] != self.before['mounts']:
            raise ValueError('VeraCrypt login-user open changed unrelated mounts')
        descriptor = open_mount_directory(str(self.target))
        try:
            mount = linux_mount_identity(str(self.target), descriptor)
        finally:
            os.close(descriptor)
        if (mount['mount_id'] != str(reference[0]) or mount['readonly'] or mount['root']['uid'] != self.identity.uid
                or mount['namespace'] != self.before['mount_namespace']):
            raise ValueError('VeraCrypt held mount differs from the original login-user session')
        self.raw_mount_id = reference[1]
        self.case.add_evidence(label + '-mount', {'mount': mount, 'raw_mount_id': reference[1], 'source': self.original})
        return mount

    def hash(self):
        descriptor = open_mount_directory(str(self.source.parent))
        try:
            return storage_fixture_image_hash(descriptor, self.original)
        finally:
            os.close(descriptor)

    def payload(self, mount, *, write):
        with MountGuard(str(self.target), mount, self.identity.uid) as guard:
            access = os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY
            descriptor = os.open(OUTPUT, access | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=guard.descriptor)
            with os.fdopen(descriptor, 'wb' if write else 'rb') as stream:
                info = os.fstat(stream.fileno())
                if info.st_mode != 0o100600 or info.st_nlink != 1 or info.st_uid != self.identity.uid:
                    raise ValueError('VeraCrypt payload is outside the private login-user mount')
                guard.check_descriptor(descriptor, writable=write)
                if write:
                    stream.write(PAYLOAD)
                    stream.flush()
                    os.fsync(descriptor)
                    return hashlib.sha256(PAYLOAD).hexdigest()
                return hashlib.sha256(stream.read(len(PAYLOAD) + 1)).hexdigest()

    def duplicate(self, secret, mount, digest):
        case = self.case
        alias = self.source.with_name('duplicate-source')
        other = self.target.with_name('duplicate-mount')
        other.mkdir(mode=0o700)
        os.link(self.source, alias, follow_symlinks=False)
        identity = self.original | {'links': 2}
        retired = False
        try:
            case.check('duplicate-fixture-ready', mount_at(other) is None and self.observe('duplicate-before', alias=alias) == mount)
            for label, source in zip(DUPLICATES, (self.source, alias), strict=True):
                result = self.terminal(label, 'mount', [source, other], secret)
                case.check(label + '-refused', type(result['exit']) is int and result['exit'] > 0
                           and result['diagnostics'].get('active-session') is True)
                case.check(label + '-source-stable', mount_at(other) is None
                           and self.observe(label + '-after', alias=alias) == mount
                           and self.payload(mount, write=False) == digest)
        finally:
            if (not case.retained and mount_at(other) is None
                    and self.observe('duplicate-retire-source', cleanup=True, alias=alias) == mount
                    and storage_source_record(alias.lstat()) == identity
                    and self.source_record(links=2) == identity):
                alias.unlink()
                other.rmdir()
                retired = self.source_record() == self.original and not alias.exists() and not other.exists()
        case.check('duplicate-leaves-retired', retired)

    def busy(self, mount, digest):
        case = self.case
        original = open_mount_directory(os.getcwd())
        try:
            with MountGuard(str(self.target), mount, self.identity.uid) as guard:
                os.fchdir(guard.descriptor)
                try:
                    held = (os.getcwd() == str(self.target) and mount_root_metadata(os.stat('.')) == mount['root']
                            and guard.check(writable=True) == mount)
                    case.add_evidence('busy-consumer', {'pid': os.getpid(), 'cwd_is_owned_mount': held})
                    case.check('busy-consumer-admitted', held)
                    result = case.private_operation('busy', self.argv('unmount', [self.target]), case.work,
                                                    self.environment, self.inputs, timeout_seconds=90)
                    terminal_check(case, 'busy-terminal-protocol', result)
                    case.check('busy-close-refused', type(result['exit']) is int and result['exit'] > 0
                               and result['diagnostics'] == {'fuse-close': True, 'device-busy': True})
                    case.check('busy-source-stable', self.observe('busy-after') == mount and guard.check(writable=True) == mount
                               and self.payload(mount, write=False) == digest)
                finally:
                    os.fchdir(original)
            released = mount_root_metadata(os.stat('.')) == mount_root_metadata(os.fstat(original))
        finally:
            os.close(original)
        case.check('busy-consumer-released', released)

    def create(self, secret):
        case = self.case
        options = ['--cipher', 'aes', '--filesystem', self.filesystem_name, self.source, '--size=512MiB']
        result = self.terminal('create', 'create', options, secret)
        case.check('create-exit', result['exit'])
        self.original = self.source_record()
        case.check('created-source-owned', self.released('created-closed'))

    def exercise(self):
        case = self.case
        correct = secrets.token_urlsafe(24).encode('ascii')
        wrong = correct + b'Z'
        self.create(correct)
        for phase in ('write', 'verify'):
            result = self.terminal(phase, 'mount', [self.source, self.target], correct)
            case.check(phase + '-exit', result['exit'])
            mount = self.observe(phase)
            case.check(phase + '-native-mount-match', True)
            digest = self.payload(mount, write=phase == 'write')
            case.add_evidence(phase + '-payload', {'sha256': digest})
            case.check(phase + '-payload-match', digest == hashlib.sha256(PAYLOAD).hexdigest()
                       and self.observe(phase + '-before-close') == mount)
            if phase == 'write' and case.recipe['id'] == 'V05':
                self.duplicate(correct, mount, digest)
            elif phase == 'write' and case.recipe['id'] == 'V06':
                self.busy(mount, digest)
            case.command(phase + '-close-exit', self.argv('unmount', [self.target]), case.work, self.environment)
            case.check(phase + '-resources-released', self.released(phase + '-closed'))
            if phase == 'write' and case.recipe['id'] == 'V04':
                before = self.hash()
                failed = self.terminal('wrong', 'mount', [self.source, self.target], wrong)
                case.check('wrong-credential-refused', type(failed['exit']) is int and failed['exit'] > 0
                           and any(failed['diagnostics'].values()))
                case.check('wrong-resources-absent', self.released('wrong-closed'))
                after = self.hash()
                case.add_evidence('wrong-ciphertext', {'before': before, 'after': after})
                case.check('wrong-ciphertext-unchanged', before == after)

    def cleanup(self):
        case = self.case
        if case.retained:
            return {'clean': False, 'problem': 'retained-command'}
        try:
            if mount_at(self.target) is not None:
                self.observe('cleanup-owned', cleanup=True)
                result = case.cleanup_operation('cleanup-close', self.argv('unmount', [self.target]), case.work,
                                                self.environment, timeout_seconds=120)
                if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
                    return {'clean': False, 'problem': 'original-volume-close-unverified'}
            if self.released('cleanup-closed', cleanup=True):
                if self.login_mounts is not None:
                    self.login_mounts.release(self.source)
                return cleanup_private_trees(case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}
        return {'clean': False, 'problem': 'original-volume-release-unverified'}


def linux_userspace_veracrypt_case(case, inputs, identity, state):
    expected = linux_userspace_veracrypt_recipe(identity.host_id, case.recipe['id'])
    if (identity.system != 'Linux' or platform.system() != 'Linux' or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key'] or case.retained):
        raise ValueError('VeraCrypt refusal requires the original Linux login-user recipe')
    run_user_veracrypt(UserspaceVeraCrypt(case, inputs, identity, state))


def run_user_veracrypt(lifecycle):
    case = lifecycle.case
    lifecycle.before = lifecycle.inventory('before')
    if lifecycle.before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('native-inventory-readable', True)
    available, required = shutil.disk_usage(lifecycle.source.parent).free, IMAGE_BYTES + 64 * 1024**2
    if available < required:
        case.block('setup', {'capability': 'case-storage-capacity', 'available_bytes': available,
                             'required_bytes': required, 'path': str(lifecycle.source.parent)})
    case.cleanup = 'unknown'
    try:
        lifecycle.reserve_mounts()
        lifecycle.exercise()
    except (OSError, ValueError, TypeError, KeyError) as error:
        case.add_evidence('userspace-veracrypt-error', {'problem': str(error)})
        case.check(case.recipe['assertions'][len(case.steps)]['id'], False)
    finally:
        cleanup = lifecycle.cleanup()
        case.add_evidence('userspace-veracrypt-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'retained'
        if not cleanup['clean'] and not case.retained:
            case.retained.append({'kind': 'userspace-veracrypt-fixture', 'operation': str(lifecycle.source), 'reason': 'protocol'})
    case.check('cleanup-complete', cleanup['clean'])
