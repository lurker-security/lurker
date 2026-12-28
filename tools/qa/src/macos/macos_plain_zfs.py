"""Own one private plain OpenZFS image for a Mac directory storage case."""

import inspect
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.macos_openzfs import CAPABILITY, PREFIX, VERSIONS, check_linkage, signature_requirement
from lurker_lab.common.records import json_bytes, read_json, reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from .macos_backing import exact_transport
from .macos_guard import boot_fields, guard_owner, trusted_path
from .macos_guardian_evidence import mount_record
from .macos_image_case import DISKUTIL, image_identity
from .macos_program import administrator_python
from lurker_lab.common.formats.macos_images import native_plist
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.recipes.pkg_inputs import administrator_file


IMAGE_BYTES = 256 * 1024**2
POOL_NAME = r'lurker_qa_[a-f0-9]{32}'
ENCRYPTED_IMAGE_POOL_NAME = r'lurker_[a-f0-9]{32}'


def macos_zfs_inventory(text):
    pools = {}
    for row in text.splitlines():
        entries = row.split('\t')
        if (len(entries) != 2 or re.fullmatch(r'[A-Za-z][A-Za-z0-9:_.-]{0,254}', entries[0]) is None
                or re.fullmatch(r'[1-9][0-9]{0,19}', entries[1]) is None
                or int(entries[1]) >= 2**64 or entries[0] in pools or entries[1] in pools.values()):
            raise ValueError('Mac OpenZFS pool inventory is malformed or ambiguous')
        pools[entries[0]] = entries[1]
    return pools


def macos_zfs_vdev_label(text, pool, *, leaf_type, file_path=None):
    if not isinstance(text, str) or not 0 < len(text) <= 16384:
        raise ValueError('Mac OpenZFS label observation exceeds its bound')
    labels = re.split(r'^LABEL [0-3] *$', text, flags=re.MULTILINE)[1:]
    if not labels or len(labels) > 4:
        raise ValueError('Mac OpenZFS requires native labels on its original image')

    def field(label, indent, key):
        matches = re.findall(rf'^ {{{indent}}}{key}: (.+?) *$', label, flags=re.MULTILINE)
        if len(matches) != 1:
            raise ValueError('Mac OpenZFS label has an absent or ambiguous identity field')
        return matches[0]

    identities = set()
    for label in labels:
        if (len(re.findall(r'^    vdev_tree: *$', label, flags=re.MULTILINE)) != 1
                or re.search(r'^ *(?:children|spares|l2cache)(?:\[|:)', label, flags=re.MULTILINE)):
            raise ValueError('Mac OpenZFS label lacks an unambiguous sole vdev')
        pool_guid, vdev_guid = (field(label, 4, name) for name in ('pool_guid', 'top_guid'))
        if (field(label, 4, 'name') != repr(pool) or field(label, 4, 'vdev_children') != '1'
                or field(label, 4, 'guid') != vdev_guid or field(label, 8, 'guid') != vdev_guid
                or field(label, 8, 'type') != repr(leaf_type)
                or (file_path is not None and field(label, 8, 'path') != "'" + file_path + "'")
                or any(re.fullmatch(r'[1-9][0-9]{0,19}', guid) is None or int(guid) >= 2**64 for guid in (pool_guid, vdev_guid))):
            raise ValueError('Mac OpenZFS label differs from the original pool and vdev')
        identities.add((pool_guid, vdev_guid))
    if len(identities) != 1:
        raise ValueError('Mac OpenZFS labels disagree on the original pool or vdev')
    return next(iter(identities))


def macos_zfs_file_label(text, pool, image):
    return macos_zfs_vdev_label(text, pool, leaf_type='file', file_path=image)


def observe_macos_zfs_pool(pool, provider, provider_bytes, output, *, mounted, leaf_type):
    listing = output('zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', pool)
    status = output('zpool', 'status', '-g', pool)
    datasets = output('zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', pool)
    properties = output('zpool', 'get', '-H', '-o', 'property,value', 'cachefile,readonly', pool)
    if set(properties.splitlines()) != {'cachefile\tnone', 'readonly\toff'} or len(properties.splitlines()) != 2:
        raise ValueError('Mac OpenZFS pool has a persistent cache or read-only policy')
    labels = output('zdb', '-l', provider)
    pool_guid, vdev_guid = macos_zfs_vdev_label(labels, pool, leaf_type=leaf_type,
                                               file_path=provider if leaf_type == 'file' else None)
    status = '\n'.join(line for line in status.splitlines() if line.strip() != 'scan: none requested')
    facts = decode_zfs_pool(pool, provider_bytes, listing, status, datasets, file_vdev=vdev_guid, mounted=mounted)
    if facts['pool_guid'] != pool_guid:
        raise ValueError('Mac OpenZFS pool GUID differs from the original vdev label')
    if leaf_type == 'disk':
        paths = output('zpool', 'status', '-P', pool)
        paths = '\n'.join(line for line in paths.splitlines() if line.strip() != 'scan: none requested')
        device_facts = decode_zfs_pool(pool, provider_bytes, listing, paths, datasets, mounted=mounted)
        if device_facts['vdev'] != provider:
            raise ValueError('Mac OpenZFS pool uses a different live virtual disk')
    return facts | {'vdev': provider, 'vdev_guid': vdev_guid}


def macos_zfs_backing_identity(pool, image, output, *, mounted):
    if re.fullmatch(POOL_NAME, pool) is None:
        raise ValueError('Mac OpenZFS requires its scoped case pool')
    return observe_macos_zfs_pool(pool, image, IMAGE_BYTES, output, mounted=mounted, leaf_type='file')


def macos_zfs_disk_identity(pool, device, device_bytes, output):
    if re.fullmatch(ENCRYPTED_IMAGE_POOL_NAME, pool) is None or re.fullmatch(r'/dev/disk[0-9]+(?:s[0-9]+)?', device) is None:
        raise ValueError('Mac OpenZFS requires its scoped pool and native virtual disk')
    return observe_macos_zfs_pool(pool, device, device_bytes, output, mounted=True, leaf_type='disk')


def macos_zfs_mount_source(pool, path, row):
    if not exact_transport(row, 'zfs'):
        raise ValueError('plain Mac OpenZFS mount requires a writable ZFS dataset')
    source, separator, _ = row.partition(' on ' + path + ' (')
    if not separator or (source != pool and re.fullmatch(r'/dev/disk[0-9]+s[0-9]+', source) is None):
        raise ValueError('plain Mac OpenZFS mount has an unexpected native source')
    return source


def verify_macos_zfs_dataset_device(pool, path, source, packet):
    details = native_plist(packet)
    expected = {'DeviceNode': source, 'DeviceIdentifier': Path(source).name, 'MountPoint': path,
                'FilesystemType': 'zfs', 'IORegistryEntryName': pool, 'VolumeName': pool}
    if any(details.get(key) != value for key, value in expected.items()) or details.get('WritableVolume') is not True:
        raise ValueError('native OpenZFS dataset device differs from its original pool or mount')


def prepare_zfs_data_directory(request):
    import subprocess

    owner, mount, pool = request['owner'], request['mount'], request['pool']
    guard_owner(owner)
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    target = Path(mount['mountpoint'])
    if (uid != owner['uid'] or target.name != 'backing' or target.parent.name != 'payload'
            or re.fullmatch(POOL_NAME, pool) is None or mount['filesystem'] != 'zfs'
            or mount['readonly'] is not False):
        raise ValueError('Mac OpenZFS initialization requires its original caller and mount')
    parent = open_mount_directory(str(target.parent))
    try:
        info = os.fstat(parent)
        if (info.st_uid, info.st_gid, info.st_mode) != (uid, gid, 0o40700):
            raise ValueError('Mac OpenZFS requires its original private caller parent')
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptor = os.open(target.name, flags, dir_fd=parent)
        try:
            rows = subprocess.check_output(['/sbin/mount'], text=True, timeout=10)
            row = mount_record(rows, str(target))
            source = macos_zfs_mount_source(pool, str(target), row)
            if source != mount['source'] or mount_root_metadata(os.fstat(descriptor)) != mount['root']:
                raise ValueError('Mac OpenZFS initialization requires the held original writable mount')
            if source != pool:
                packet = subprocess.check_output([DISKUTIL, 'info', '-plist', source], timeout=10)
                verify_macos_zfs_dataset_device(pool, str(target), source, packet)
            os.mkdir('data', mode=0o700, dir_fd=descriptor)
            data = os.open('data', flags, dir_fd=descriptor)
            try:
                if os.fstat(data).st_dev != mount['root']['device']:
                    raise ValueError('Mac OpenZFS data directory is outside the original mount')
                os.fchown(data, uid, gid)
                os.fchmod(data, 0o700)
            finally:
                os.close(data)
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)
    guard_owner(owner)


def administrator_zfs_directory_source():
    functions = (unique_object, reject_constant, load_json, trusted_path, boot_fields, guard_owner,
                 open_mount_directory, mount_root_metadata, mount_record, exact_transport, native_plist,
                 macos_zfs_mount_source, verify_macos_zfs_dataset_device, prepare_zfs_data_directory)
    return ('import json,os,plistlib,re,stat,sys\nfrom pathlib import Path\nfrom xml.parsers.expat import ExpatError\n'
            + f'POOL_NAME={POOL_NAME!r}\nDISKUTIL={DISKUTIL!r}\n'
            + '\n'.join(inspect.getsource(fun) for fun in functions)
            + '\nraw=sys.stdin.buffer.read(16385)\nif len(raw)>16384: raise ValueError("oversized OpenZFS request")\n'
            + 'prepare_zfs_data_directory(load_json(raw))\n')


def verified_zpool_creator(lifecycle, zpool):
    """Independently verify the creator before the case can allocate storage."""
    release = PREFIX / 'release.json'
    program = PREFIX / 'zpool-create'
    if administrator_file(release)[0] != str(release) or release.stat().st_size > 4096:
        raise ValueError('unexpected administrator OpenZFS receipt path or size')
    receipt = read_json(release)
    if (not isinstance(receipt, dict) or set(receipt) != {'source', 'team', 'sha256'}
            or receipt['source'] != inputs('macos-openzfs')['sha256']
            or not isinstance(receipt['sha256'], str) or not re.fullmatch('[a-f0-9]{64}', receipt['sha256'])):
        raise ValueError('unexpected OpenZFS creator receipt')
    tool = administrator_file(program, receipt['sha256'])
    info = program.lstat()
    if tool[0] != str(program) or info.st_nlink != 1 or info.st_mode & 0o6000:
        raise ValueError('unsafe OpenZFS creator installation')
    check_linkage(program)
    requirement = signature_requirement(receipt['team'])
    lifecycle.native('zfs-creator-signature', ['/usr/bin/codesign', '--verify', '--strict', requirement, str(program)])
    if (lifecycle.native('zfs-creator-check', [str(program), '--check']) != CAPABILITY
            or lifecycle.native('zfs-native-versions', [administrator_file(*zpool)[0], '--version']) != VERSIONS):
        raise ValueError('OpenZFS creator, host tools and driver must match')
    return administrator_file(*tool)


class MacPlainZFSImage:
    def __init__(self, lifecycle, parent):
        self.lifecycle = lifecycle
        self.source = parent / 'backing.zfs'
        self.mountpoint = parent / 'backing'
        self.directory = self.mountpoint / 'data'
        self.pool = 'lurker_qa_' + uuid4().hex
        self.pools_before = self.source_identity = self.pool_identity = self.original = None

    def verify_source(self):
        if image_identity(self.source, os.getuid()) != self.source_identity or self.source.lstat().st_size != IMAGE_BYTES:
            raise ValueError('plain Mac OpenZFS backing changed its original image identity')

    def zfs(self, label, name, *arguments, cleanup=False):
        path, digest = self.tools[name]
        tool, _ = administrator_file(path, digest)
        return self.lifecycle.native(label, [self.lifecycle.sudo, '-n', '--', tool, *arguments],
                                     cleanup=cleanup).decode('ascii', 'strict')

    def pool_inventory(self, label, *, cleanup=False):
        return macos_zfs_inventory(self.zfs(label, 'zpool', 'list', '-H', '-o', 'name,guid', cleanup=cleanup))

    def inspect_pool(self, label, *, mounted, cleanup=False):
        self.verify_source()
        index = 0

        def output(name, *arguments):
            nonlocal index
            index += 1
            return self.zfs(f'{label}-{index}', name, *arguments, cleanup=cleanup)

        observed = macos_zfs_backing_identity(self.pool, str(self.source), output, mounted=mounted)
        if (self.pool_identity is not None and observed != self.pool_identity
                or self.pool_inventory(label + '-inventory', cleanup=cleanup) != self.pools_before | {self.pool: observed['pool_guid']}):
            raise ValueError('plain Mac OpenZFS pool or native inventory changed')
        self.verify_source()
        return observed

    def mounted(self, label, *, cleanup=False):
        path = str(self.mountpoint)
        lifecycle = self.lifecycle
        row = mount_record(lifecycle.mounts(label + '-mounts', cleanup=cleanup), path)
        source = macos_zfs_mount_source(self.pool, path, row)
        mount = lifecycle.probe.read_mount(path)
        if (mount['source'] != source or mount['filesystem'] != 'zfs' or mount['readonly'] is not False
                or mount['root']['device'] == self.source.stat().st_dev):
            raise ValueError('held descriptor does not identify the original writable OpenZFS dataset')
        if source != self.pool:
            packet = lifecycle.native(label + '-device', [DISKUTIL, 'info', '-plist', source], cleanup=cleanup)
            verify_macos_zfs_dataset_device(self.pool, path, source, packet)
        return mount

    def check_prerequisites(self):
        lifecycle = self.lifecycle
        try:
            mount = next(path for path in ('/usr/local/zfs/bin/mount_zfs',
                                            '/Library/Filesystems/zfs.fs/Contents/Resources/mount_zfs') if Path(path).is_file())
            self.tools = {name: administrator_file(path) for name, path in {
                'zfs': '/usr/local/zfs/bin/zfs', 'zpool': '/usr/local/zfs/bin/zpool', 'zdb': '/usr/local/zfs/bin/zdb',
                'mount_zfs': mount}.items()}
            self.tools['creator'] = verified_zpool_creator(lifecycle, self.tools['zpool'])
            # macOS allows the login user to execute system sudo without reading it.
            lifecycle.sudo = str(trusted_path(lifecycle.sudo))
            self.admin = administrator_python()
            self.pools_before = self.pool_inventory('zfs-backing-baseline')
        except (OSError, StopIteration, ValueError) as error:
            if lifecycle.case.retained:
                raise ValueError('plain Mac OpenZFS prerequisite command did not release')
            lifecycle.case.block('setup', {'capability': 'native-mac-openzfs', 'problem': str(error)})
        if self.pool in self.pools_before:
            raise ValueError('plain Mac OpenZFS case pool already exists')
        lifecycle.case.add_evidence('zfs-backing-tools', self.tools)

    def attach(self):
        lifecycle = self.lifecycle
        with self.source.open('xb') as image:
            os.fchmod(image.fileno(), 0o600)
            image.truncate(IMAGE_BYTES)
            info = os.fstat(image.fileno())
            self.source_identity = (info.st_dev, info.st_ino)
        self.verify_source()
        self.mountpoint.mkdir(mode=0o700)
        device, inode = self.source_identity
        self.zfs('zfs-backing-format', 'creator', '--file', self.pool, str(self.source), f'{device}:{inode}:0')
        self.pool_identity = self.inspect_pool('zfs-backing-formatted', mounted=False)
        self.zfs('zfs-backing-mount', 'mount_zfs', '-o', 'rw', self.pool, str(self.mountpoint))
        mount = self.mounted('zfs-backing-ready')
        self.inspect_pool('zfs-backing-mounted', mounted=True)
        code = administrator_zfs_directory_source()
        request = json_bytes({'owner': lifecycle.owner, 'mount': mount, 'pool': self.pool})
        argv = [lifecycle.sudo, '-n', '--', self.admin, '-I', '-S', '-B', '-c', code]
        operation = lifecycle.case.operation('zfs-backing-data-owner', argv, lifecycle.case.work, lifecycle.environment,
                                             timeout_seconds=30, control_input=request)
        if operation['status'] != 'completed' or operation['exit'] != 0 or lifecycle.case.retained:
            raise ValueError('plain Mac OpenZFS data directory initialization failed')
        self.original = self.observe('zfs-backing-created')
        return self.original

    def observe(self, label, *, cleanup=False):
        pool = self.inspect_pool(label + '-pool', mounted=True, cleanup=cleanup)
        mount = self.mounted(label, cleanup=cleanup)
        descriptor = open_mount_directory(str(self.directory))
        try:
            info = mount_root_metadata(os.fstat(descriptor))
            if ((info['device'], info['uid'], info['gid'], info['mode']) !=
                    (mount['root']['device'], os.getuid(), os.getgid(), 0o40700)
                    or info != mount_root_metadata(self.directory.lstat())):
                raise ValueError('plain Mac OpenZFS data directory changed its device or caller identity')
        finally:
            os.close(descriptor)
        observed = {'mount': mount, 'directory': {'path': str(self.directory), **info}, 'pool': pool}
        if self.original is not None and self.original != observed:
            raise ValueError('plain Mac OpenZFS backing changed its original dataset or directory')
        self.lifecycle.case.add_evidence(label + '-identity', observed)
        return observed

    def retire(self, label, *, cleanup=False):
        lifecycle = self.lifecycle
        if self.pools_before is None:
            return lifecycle.detached(label + '-state-after', cleanup=cleanup)
        pools = self.pool_inventory(label + '-pools-before', cleanup=cleanup)
        path = str(self.mountpoint)
        row = mount_record(lifecycle.mounts(label + '-table-before', cleanup=cleanup), path)
        if self.pool in pools:
            if row is not None:
                self.inspect_pool(label + '-mounted', mounted=True, cleanup=cleanup)
                self.mounted(label + '-owned', cleanup=cleanup)
                lifecycle.native(label + '-unmount', [lifecycle.sudo, '-n', '--', DISKUTIL, 'unmount', path], cleanup=cleanup)
            if mount_record(lifecycle.mounts(label + '-table-unmounted', cleanup=cleanup), path) is not None:
                raise ValueError('plain Mac OpenZFS mount remains active before pool export')
            self.inspect_pool(label + '-unmounted', mounted=False, cleanup=cleanup)
            self.zfs(label + '-export', 'zpool', 'export', self.pool, cleanup=cleanup)
        elif row is not None:
            raise ValueError('plain Mac OpenZFS mount exists without its original pool')
        return (self.pool_inventory(label + '-pools-after', cleanup=cleanup) == self.pools_before
                and lifecycle.detached(label + '-state-after', cleanup=cleanup))
