"""Run the full V01 workload on an Apple or VeraCrypt ext4 file vault."""

from lurker_lab.suites.storage.storage_commands import cli_size
import os
from pathlib import Path
import stat

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.file_crypto.file_objects import identity as file_identity
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from .macos_backing import exact_transport
from .macos_guardian_evidence import mount_record, private_session, registry_sessions, session_path
from .macos_image_case import MacImageLifecycle, admit_image_case, image_identity
from .macos_image_evidence import owned_whole_image_device
from .macos_image_recipe import macos_image_recipe
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_FILE_BYTES, VERACRYPT_HEADER_REGION, veracrypt_header_digests


OPERATION = 'macos-ext4-storage'
BACKENDS = ('apple', 'veracrypt')
IMAGE_BYTES = 512 * 1024**2


def macos_ext4_storage_recipe(backend):
    if backend not in BACKENDS:
        raise ValueError('Mac ext4 file storage requires Apple or VeraCrypt')
    apple = backend == 'apple'
    base = macos_image_recipe('apple')
    checks = base['assertions'][:7 if apple else 6]
    checks[1:1] = [assertion('pinned-inputs-match'), assertion('native-ext4-tools-ready')]
    checks.extend(macos_storage_assertions(filesystem='ext4'))
    if not apple:
        checks.append(assertion('original-headers-preserved'))
    checks.extend((assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    parameters = {name: value for name, value in base['parameters'].items() if name != 'payload_sha256'}
    parameters.update(backend=backend, filesystem='ext4', size_gb='0.5', image_encrypted=apple, inputs=storage_sources())
    return base | {'id': 'V01', 'key': f'macos/V01/{backend}/ext4/inner/file/login-user/cli/passphrase/aes/default',
                   'operation': OPERATION, 'timeout_seconds': 1800, 'assertions': checks, 'parameters': parameters}


def ext4_mount_matches(record, source, original, mountpoint, apple, table, mount):
    row = mount_record(table, mountpoint)
    return (record.get('apple') is apple and record.get('readonly') is False
            and record.get('kind') == 'Ext4' and record.get('guardian') is None and record.get('vm_protocol') is None
            and record.get('source') == str(source) and (record.get('source_dev'), record.get('source_ino')) == original
            and record.get('mountpoint') == mountpoint and record.get('mount_identity') == row
            and exact_transport(row, 'fuse-t', 'local', 'fskit')
            and row.startswith(mount['source'] + ' on ' + mountpoint + ' (')
            and mount['filesystem'] == 'fuse-t' and mount['readonly'] is False
            and mount['root']['device'] == record.get('mount_dev'))


def ext4_provider_identity(path, size, expected, *, block):
    def stable(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_rdev, info.st_size, info.st_uid)

    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        native = stat.S_ISBLK(info.st_mode) and info.st_rdev and info.st_uid in {0, os.getuid()}
        regular = (stat.S_ISREG(info.st_mode) and info.st_size == size and info.st_uid == os.getuid()
                   and not info.st_mode & 0o077)
        if (not (native if block else regular) or (info.st_dev, info.st_ino) != expected
                or stable(path.lstat()) != stable(info)):
            raise ValueError('macOS ext4 provider changed before the read-only superblock check')
        filesystem = decode_ext4_superblock(os.pread(descriptor, 1024, 1024), size)
        if stable(os.fstat(descriptor)) != stable(info) or stable(path.lstat()) != stable(info):
            raise ValueError('macOS ext4 provider changed during the read-only superblock check')
        return filesystem
    finally:
        os.close(descriptor)


class MacExt4Storage(MacImageLifecycle):
    def __init__(self, case, inputs, identity, state, archive, owner):
        super().__init__(case, inputs, state, case.recipe['parameters']['backend'])
        self.identity, self.owner, self.package = identity, owner, state
        self.apple = self.backend == 'apple'
        self.plaintext_bytes = IMAGE_BYTES if self.apple else VERACRYPT_FILE_BYTES - 2 * VERACRYPT_HEADER_REGION
        if not self.apple:
            self.source = self.source.with_name('vault.hc')
        self.mount_parent = self.source.parent / 'plain'
        self.mountpoint = str(self.mount_parent / 'mount')
        self.mount_baseline = self.registry_baseline = self.session = self.mounted = None
        self.payload_inputs = prepare_storage_case_inputs(case, archive)
        self.sudo = identity.sudo
        roots = ('/usr/local/libexec/lurker-filesystems', '/usr/local/bin', '/usr/local/sbin', '/opt/homebrew/bin', '/opt/homebrew/sbin')
        formatters = [Path(roots[0]) / 'mkfs.ext4', Path('/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4'),
                      Path('/usr/local/opt/e2fsprogs/sbin/mkfs.ext4'), *(Path(root) / 'mkfs.ext4' for root in roots[1:])]
        try:
            self.admin = administrator_python()
            self.driver = administrator_file(next(Path(root) / 'fuse-ext2' for root in roots
                                                  if os.access(Path(root) / 'fuse-ext2', os.X_OK)))
            formatter = next(path.resolve(strict=True) for path in formatters if path.is_file() and os.access(path, os.X_OK))
        except (OSError, ValueError, StopIteration):
            case.block('setup', {'capability': 'native-mac-ext4-formatter-and-fskit-driver'})
        case.add_evidence('ext4-tools', {'driver': {'path': self.driver[0], 'sha256': self.driver[1]},
                                       'formatter': {'path': str(formatter), 'sha256': sha256_file(formatter)}})
        case.check('native-ext4-tools-ready', True)

    def mounts(self, label, *, cleanup=False):
        return self.native(label, ['/sbin/mount'], cleanup=cleanup).decode('utf-8')

    def detached(self, label, *, cleanup=False):
        if not super().detached(label + '-disks', cleanup=cleanup):
            return False
        if self.mount_baseline is None or self.registry_baseline is None:
            return self.session is None
        table = self.mounts(label + '-mounts', cleanup=cleanup)
        return (sorted(table.splitlines()) == self.mount_baseline and registry_sessions() == self.registry_baseline
                and (self.mounted is None or self.apple or not os.path.lexists(self.mounted['provider'])))

    def binding(self, label, *, cleanup=False):
        record = private_session(self.session)
        table = self.mounts(label + '-mounts', cleanup=cleanup)
        mount = self.probe.read_mount(self.mountpoint)
        if (not self.source_unchanged() or not ext4_mount_matches(record, self.source, self.source_identity,
                self.mountpoint, self.apple, table, mount)):
            raise ValueError('installed ext4 filesystem session is not the original writable FSKit mount')
        current = self.inventory(label + '-disks', cleanup=cleanup)
        image = Path(record['image'])
        expected = (record['image_dev'], record['image_ino'])
        if self.apple:
            device = owned_whole_image_device(current, self.before, str(self.source), self.plaintext_bytes)
            if image != self.source or expected != self.source_identity or record['native_device'] != device or record['auxiliary_mount']:
                raise ValueError('Apple ext4 session lost its owned virtual disk')
            provider = Path(device)
            info = provider.lstat()
            expected = info.st_dev, info.st_ino
        else:
            auxiliary = mount_record(table, str(image.parent))
            if (current != self.before or record['native_device'] is not None or not image.is_absolute()
                    or image != image.resolve(strict=True) or image.name != 'volume.dmg'
                    or auxiliary is None or auxiliary in self.mount_baseline or auxiliary != record['auxiliary_mount']):
                raise ValueError('VeraCrypt ext4 session lost its owned auxiliary provider')
            provider = image
        pid = record['pid']
        if type(pid) is not int or pid <= 1:
            raise ValueError('ext4 session has no live native driver')
        argv = ['/bin/ps', '-p', str(pid), '-o', 'lstart=', '-o', 'stat=', '-o', 'comm=']
        process = self.native(label + '-driver', argv, cleanup=cleanup).decode('utf-8').split(maxsplit=6)
        if (len(process) != 7 or ' '.join(process[:5]) != record['process_start'] or process[5].startswith('Z')
                or administrator_file(process[6].strip(), self.driver[1])[0] != self.driver[0]):
            raise ValueError('ext4 session driver differs from the trusted native process')
        return {'provider': str(provider), 'provider_identity': expected, 'mount': mount, 'session': record}

    def observe(self, label, *, cleanup=False):
        owned = self.binding(label, cleanup=cleanup)
        if self.mounted is None:
            self.mounted = owned
        provider, expected, mount = Path(owned['provider']), owned['provider_identity'], owned['mount']
        filesystem = ext4_provider_identity(provider, self.plaintext_bytes, expected, block=self.apple)
        if private_session(self.session) != owned['session'] or self.probe.read_mount(self.mountpoint) != mount:
            raise ValueError('ext4 session changed during its native observation')
        observed = {'provider': str(provider), 'provider_identity': list(expected), 'mount': mount, 'filesystem': filesystem,
                    'driver': {'pid': owned['session']['pid'], 'executable': self.driver[0], 'sha256': self.driver[1]}}
        self.case.add_evidence(label + '-ext4', observed)
        return observed

    def cleanup(self):
        if self.mounted is not None and self.volume is None and not self.case.retained:
            try:
                if self.binding('ext4-reconcile', cleanup=True) == self.mounted:
                    self.native('closed-ext4-volume', self.close_arguments(), cleanup=True)
            except (OSError, ValueError, TypeError, KeyError):
                pass  # The inherited release check reports unresolved native ownership.
        return super().cleanup()

    def header_digests(self):
        if not self.source_unchanged():
            raise ValueError('VeraCrypt headers require the original file vault')
        return veracrypt_header_digests(self.source, file_identity(self.source.lstat()))

    def exercise(self, passphrase):
        case = self.case
        self.mount_baseline = sorted(self.mounts('ext4-before').splitlines())
        self.registry_baseline = registry_sessions()
        self.mount_parent.mkdir(mode=0o700)
        if self.apple:
            self.create_image(passphrase)
            case.add_evidence('encrypted-apple-envelope', self.apple_create_profile())
            headers = None
        else:
            size = case.recipe['parameters']['size_gb']
            self.terminal('create', 'create', ['--cipher', 'aes', '--filesystem', 'ext4', str(self.source), cli_size(size)], passphrase)
            self.source_identity = image_identity(self.source, self.identity.uid)
            case.check('private-image-created', self.source.lstat().st_size == VERACRYPT_FILE_BYTES)
            case.check('create-left-image-detached', self.detached('created'))
            headers = self.header_digests()
        self.session = session_path(self.source_identity)
        compiled, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        original = None
        for phase in PHASES:
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase,
                          backend=self.backend if phase == 'write' or self.backend == 'veracrypt' else 'auto')
            self.volume = self.observe(phase + '-mounted')
            original = original or self.volume['filesystem']
            case.check(phase + '-original-native-mount', original == self.volume['filesystem'])
            mount = self.volume['mount']
            verify_macos_storage_workload(self, phase, mount, compiled=compiled)
            if phase == 'write':
                verify_macos_storage_workload(self, 'namespace', mount, compiled=compiled)
            elif phase == 'verify':
                verify_macos_storage_access(self, mount, self.probe)
            self.close(phase + '-close', phase + '-volume-before-close')
            case.check(phase + '-detached', self.detached(phase + '-after-close'))
            self.volume = self.mounted = None
        if headers is not None:
            final = self.header_digests()
            case.add_evidence('original-headers', {'before': headers, 'after': final})
            case.check('original-headers-preserved', final == headers)
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


def macos_ext4_storage_case(case, inputs, identity, state, archive, owner):
    admit_image_case(case, identity, macos_ext4_storage_recipe(case.recipe['parameters']['backend']))
    if (not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('Mac ext4 storage requires its assigned host lock')
    MacExt4Storage(case, inputs, identity, state, archive, owner).run()
