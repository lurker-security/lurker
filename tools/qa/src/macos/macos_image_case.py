"""Create, close and reopen one disposable macOS file with the installed CLI."""

from lurker_lab.suites.storage.storage_commands import cli_size, method_options
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import platform
import secrets
import stat

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.file_crypto.file_objects import identity as file_identity
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from .macos_image_evidence import apfs_volume, apple_image_profile, disk_image_encryption, image_topology, mounted_volume
from .macos_image_recipe import PAYLOAD, macos_image_metadata_recipe, macos_image_recipe
from .macos_smoke import capture_state
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, grant_directories


HDIUTIL = '/usr/bin/hdiutil'
DISKUTIL = '/usr/sbin/diskutil'


def image_identity(path, uid):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != uid or info.st_nlink != 1 or info.st_size <= 0):
        raise ValueError('case image is absent or is not a private login-owned regular file')
    return (info.st_dev, info.st_ino)


def private_image_digest(lifecycle, limit):
    """Bind the complete bounded disk image to the original private inode."""
    if not lifecycle.source_unchanged():
        raise ValueError('private image identity changed before hashing')
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(lifecycle.source, flags), 'rb') as image:
        info = os.fstat(image.fileno())
        if (not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != lifecycle.source_identity
                or not 0 < info.st_size <= limit):
            raise ValueError('private image changed or exceeds the fixture size limit')
        digest = hashlib.file_digest(image, 'sha256').hexdigest()
        if any(file_identity(item) != file_identity(info) for item in
               (os.fstat(image.fileno()), lifecycle.source.lstat())):
            raise ValueError('private image changed during hashing')
        return digest


@contextmanager
def held_image_mount(mountpoint, device):
    native = os.stat('/dev/' + device, follow_symlinks=False)
    if not stat.S_ISBLK(native.st_mode):
        raise ValueError('test APFS volume lacks its native block identity')
    directory = open_mount_directory(mountpoint)
    try:
        if os.fstat(directory).st_dev != native.st_rdev:
            raise ValueError('held mount descriptor differs from the native test volume')
        yield directory, native.st_rdev
    finally:
        os.close(directory)


def mount_permissions(mountpoint, device):
    with held_image_mount(mountpoint, device) as (directory, _):
        info = os.fstat(directory)
        return {'uid': info.st_uid, 'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode),
                'login_uid': os.getuid(), 'login_gid': os.getgid(),
                'readable': os.access('.', os.R_OK, dir_fd=directory),
                'writable': os.access('.', os.W_OK, dir_fd=directory),
                'searchable': os.access('.', os.X_OK, dir_fd=directory)}


def payload_digest(mountpoint, device, *, write=False):
    with held_image_mount(mountpoint, device) as (directory, filesystem):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY
        descriptor = os.open('m01-proof.txt', flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
        with os.fdopen(descriptor, 'wb' if write else 'rb') as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_dev != filesystem or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise ValueError('test payload does not belong to the held private volume')
            if write:
                file.write(PAYLOAD)
                file.flush()
                os.fsync(file.fileno())
                data = PAYLOAD
            else:
                data = file.read(len(PAYLOAD) + 1)
        return hashlib.sha256(data).hexdigest()


class MacImageLifecycle:
    def __init__(self, case, inputs, state, backend):
        self.case, self.inputs, self.backend = case, inputs, backend
        self.binary = installed_candidate(case, state)
        self.environment = private_environment(case, inputs)
        self.source = case.work / 'payload/vault.dmg'
        self.mountpoint = str(self.source.with_name('mount'))
        self.encrypted_volume = case.recipe['parameters']['volume_encrypted']
        self.source_identity = self.volume = None
        self.inspection = None
        self.apfs_create_profile = None

    def inventory(self, label, *, cleanup=False):
        _, value = capture_state(self.case, self.inputs, self.environment, label, cleanup=cleanup)
        if value.get('valid') is not True:
            raise ValueError('native disk inventory is unavailable')
        return value

    def native(self, label, argv, *, cleanup=False):
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(label, argv, self.case.work, self.environment, timeout_seconds=30)
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise ValueError('macOS test image command did not complete: ' + label)
        with Path(result['log']).open('rb') as stream:
            return stream.read(16 * 1024**2 + 1)

    def terminal(self, label, action, arguments, passphrase, *, backend=None):
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        argv = [self.binary, action, *method_options(backend or self.backend), *arguments]
        mode = self.case.recipe['parameters'].get('terminal_input')
        result = self.case.private_terminal_operation(label, argv, self.case.work, self.environment, self.inputs,
                                                     prompts, [passphrase] * len(prompts), timeout_seconds=90, credential_mode=mode)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def source_unchanged(self):
        return self.source_identity == image_identity(self.source, os.getuid())

    def closed_ciphertext(self, expected_bytes):
        info = file_identity(self.source.lstat())
        if not self.source_unchanged() or info['bytes'] != expected_bytes:
            raise ValueError('The closed VeraCrypt image changed identity or size')
        fd = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as image:
            if file_identity(os.fstat(fd)) != info:
                raise ValueError('The closed image changed before the digest check')
            digest = hashlib.file_digest(image, 'sha256').hexdigest()
            if file_identity(os.fstat(fd)) != info or file_identity(self.source.lstat()) != info:
                raise ValueError('The closed image changed during the digest check')
        return info | {'sha256': digest}

    def apple_create_profile(self):
        original = file_identity(self.source.lstat())
        if (not self.source_unchanged()
                or (original['device'], original['inode']) != self.source_identity):
            raise ValueError('Apple metadata requires the original private test image')
        fd = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if file_identity(os.fstat(fd)) != original:
                raise ValueError('Apple image changed before its public header read')
            profile = apple_image_profile(os.read(fd, 96), original['bytes'])
            if file_identity(os.fstat(fd)) != original or file_identity(self.source.lstat()) != original:
                raise ValueError('Apple image changed during its public header read')
            return profile
        finally:
            os.close(fd)

    def observe(self, label, *, locked=False, cleanup=False):
        if not self.source_unchanged():
            raise ValueError('test image changed its original file identity')
        current = self.inventory(label + '-topology', cleanup=cleanup)
        topology = image_topology(current, self.before, str(self.source))
        if locked and topology['mount'] is not None:
            raise ValueError('locked test APFS volume has an unexpected mount')
        apfs = self.native(label + '-apfs', [DISKUTIL, 'apfs', 'list', '-plist', topology['container']], cleanup=cleanup)
        identity = apfs_volume(apfs, topology, encrypted=self.encrypted_volume, locked=locked,
                               include_profile=self.encrypted_volume and self.case.recipe['id'] == 'V09')
        if locked:
            observed = topology | identity
        else:
            details = self.native(label + '-info', [DISKUTIL, 'info', '-plist', self.mountpoint], cleanup=cleanup)
            observed = mounted_volume(details, topology, identity, self.mountpoint)
        self.case.add_evidence(label + '-identity', observed)
        return observed

    def detached(self, label, *, cleanup=False):
        return self.inventory(label, cleanup=cleanup) == self.before

    def probe_locked(self, label):
        if not self.source_unchanged() or not self.detached(label + '-before'):
            raise ValueError('locked APFS inspection requires the isolated detached case image')
        self.native(label + '-attach', [HDIUTIL, 'attach', '-nomount', '-nobrowse', '-readonly', '-plist', str(self.source)])
        observed = self.observe(label + '-locked', locked=True)
        self.inspection = observed
        if label == 'created':
            self.apfs_create_profile = observed.get('profile')
        self.native(label + '-detach', [HDIUTIL, 'detach', observed['carrier']])
        if not self.detached(label + '-after'):
            raise ValueError('native APFS inspection did not restore the initial topology')
        self.inspection = None
        return observed['uuid']

    def close_arguments(self):
        return [self.binary, 'unmount', '--method', self.backend, self.mountpoint]

    def close(self, label, assertion):
        observed = self.observe(label + '-before')
        self.case.check(assertion, observed == self.volume)
        self.case.command(label + '-exit', self.close_arguments(), self.case.work, self.environment)

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            if not self.detached('final-inventory', cleanup=True):
                if self.inspection is not None:
                    observed = self.observe('reconcile-locked', locked=True, cleanup=True)
                    if observed == self.inspection:
                        self.native('detached-inspection', [HDIUTIL, 'detach', observed['carrier']], cleanup=True)
                elif self.volume is not None:
                    observed = self.observe('reconcile-mounted', cleanup=True)
                    if observed == self.volume:
                        self.native('closed-volume', self.close_arguments(), cleanup=True)
                if not self.detached('released-inventory', cleanup=True):
                    return {'clean': False, 'problem': 'native-image-ownership-unresolved'}
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}

    def prepare_image_prerequisites(self):
        """Check read-only host prerequisites before creating a fixture."""

    def run(self):
        case = self.case
        try:
            self.before = self.inventory('native-before')
        except (OSError, ValueError):
            if case.retained:
                case.check('native-inventory-readable', False)
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', True)
        fixture_started = False
        try:
            self.prepare_image_prerequisites()
            grant_directories(case, 'payload')
            fixture_started = True
            case.cleanup = 'unknown'
            passphrase = secrets.token_urlsafe(24).encode('ascii')
            self.exercise(passphrase)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('native-image-error', {'problem': str(error)})
            assertion = case.recipe['assertions'][len(case.steps)]['id']
            case.check(assertion, None)
        finally:
            if fixture_started or case.retained:
                cleaned = self.cleanup()
                case.cleanup = 'clean' if cleaned['clean'] else 'retained'
                if not cleaned['clean'] and not case.retained:
                    case.retained.append({'kind': 'macos-test-image', 'operation': str(self.source), 'reason': 'protocol'})
                case.add_evidence('image-cleanup', cleaned)
        case.check('cleanup-complete', cleaned['clean'])

    def create_image(self, passphrase):
        case, expected = self.case, self.case.recipe['parameters']
        self.terminal('create', 'create', ['--filesystem', expected['filesystem'], str(self.source), cli_size(expected['size_gb'])], passphrase)
        try:
            self.source_identity = image_identity(self.source, os.getuid())
        except (OSError, ValueError):
            pass
        case.check('private-image-created', self.source_identity is not None)
        case.check('create-left-image-detached', self.detached('after-create'))
        encrypted = self.native('outer-encryption', [HDIUTIL, 'isencrypted', '-plist', str(self.source)])
        case.check('image-level-encryption', disk_image_encryption(encrypted))
        locked_uuid = self.probe_locked('created') if self.encrypted_volume else None
        if self.encrypted_volume:
            case.check('new-apfs-volume-locked', bool(locked_uuid))
        return locked_uuid

    def exercise(self, passphrase):
        case, expected = self.case, self.case.recipe['parameters']
        locked_uuid = self.create_image(passphrase)
        if case.recipe['id'] == 'V09':
            if self.encrypted_volume:
                case.check('native-apfs-create-profile-match', self.apfs_create_profile == expected['native_profile']
                           and self.source_unchanged())
                return
            profile = self.apple_create_profile()
            case.add_evidence('apple-image-create-profile', profile)
            case.check('apple-image-create-profile-match', profile == expected['native_profile'])
        operands = [str(self.source), self.mountpoint]
        self.terminal('open', 'mount', operands, passphrase)
        self.volume = self.observe('opened')
        first_uuid = self.volume['uuid']
        case.check('mounted-volume-identified', locked_uuid is None or locked_uuid == first_uuid)
        if self.encrypted_volume:
            first_permissions = mount_permissions(self.mountpoint, self.volume['volume'])
            case.add_evidence('opened-root-permissions', first_permissions)
            case.check('mounted-root-permissions-recorded', True)
        else:
            digest = payload_digest(self.mountpoint, self.volume['volume'], write=True)
            case.check('native-payload-written', digest == expected['payload_sha256'])
        self.close('close', 'volume-identity-before-close')
        case.check('first-close-detached', self.detached('after-close'))
        self.volume = None
        if self.encrypted_volume:
            case.check('closed-apfs-volume-locked', self.probe_locked('closed') == first_uuid)
        self.terminal('reopen', 'mount', operands, passphrase)
        self.volume = self.observe('reopened')
        case.check('reopened-volume-identified', self.volume['uuid'] == first_uuid)
        if self.encrypted_volume:
            permissions = mount_permissions(self.mountpoint, self.volume['volume'])
            case.add_evidence('reopened-root-permissions', permissions)
            case.check('reopened-root-permissions-match', permissions == first_permissions)
        else:
            digest = payload_digest(self.mountpoint, self.volume['volume'])
            case.add_evidence('payload-digest', {'expected': expected['payload_sha256'], 'reopened': digest})
            case.check('reopened-payload-digest', digest == expected['payload_sha256'])
        self.close('final-close', 'volume-identity-before-final-close')
        case.check('final-close-detached', self.detached('after-final-close'))


def admit_image_case(case, identity, expected):
    if (platform.system() != 'Darwin' or identity.system != 'Darwin' or identity.host_id != 'macos'
            or identity.uid <= 0 or os.getuid() != identity.uid or os.geteuid() != identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Mac image case requires the assigned login user and frozen regular-file recipe')


def macos_image_case(case, inputs, identity, state):
    backend = case.recipe['parameters']['backend']
    recipe = macos_image_metadata_recipe if case.recipe['id'] == 'V09' else macos_image_recipe
    expected = recipe(backend)
    admit_image_case(case, identity, expected)
    MacImageLifecycle(case, inputs, state, backend).run()
