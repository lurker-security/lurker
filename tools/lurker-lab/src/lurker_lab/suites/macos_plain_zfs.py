"""Own one private plain OpenZFS image for a Mac directory storage case."""

import inspect
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from .bundles import load_json
from .linux_zfs_identity import decode_zfs_pool
from .macos_backing import exact_transport
from .macos_guard import boot_fields, guard_owner, trusted_path
from .macos_guardian_evidence import mount_record
from .macos_image_case import image_identity
from .mount_paths import mount_root_metadata, open_mount_directory
from .pkg_inputs import administrator_file


IMAGE_BYTES = 256 * 1024**2
POOL_NAME = r'lurker_qa_[a-f0-9]{32}'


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


def macos_zfs_backing_identity(pool, image, output, *, mounted):
    if re.fullmatch(POOL_NAME, pool) is None:
        raise ValueError('Mac OpenZFS requires its scoped case pool')
    listing = output('zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', pool)
    status = output('zpool', 'status', '-LP', pool)
    datasets = output('zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', pool)
    properties = output('zpool', 'get', '-H', '-o', 'property,value', 'cachefile,readonly', pool)
    if set(properties.splitlines()) != {'cachefile\tnone', 'readonly\toff'} or len(properties.splitlines()) != 2:
        raise ValueError('Mac OpenZFS pool has a persistent cache or read-only policy')
    status = '\n'.join(line for line in status.splitlines() if line.strip() != 'scan: none requested')
    return decode_zfs_pool(pool, IMAGE_BYTES, listing, status, datasets, file_vdev=image, mounted=mounted)


def prepare_zfs_data_directory(request):
    import subprocess

    owner, mount = request['owner'], request['mount']
    guard_owner(owner)
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    target = Path(mount['mountpoint'])
    if (uid != owner['uid'] or target.name != 'backing' or target.parent.name != 'payload'
            or re.fullmatch(POOL_NAME, mount['source']) is None or mount['filesystem'] != 'zfs'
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
            if (row is None or not row.startswith(mount['source'] + ' on ' + str(target) + ' (')
                    or not exact_transport(row, 'zfs') or mount_root_metadata(os.fstat(descriptor)) != mount['root']):
                raise ValueError('Mac OpenZFS initialization requires the held original writable mount')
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
                 open_mount_directory, mount_root_metadata, mount_record, exact_transport, prepare_zfs_data_directory)
    return ('import json,os,re,stat,sys\nfrom pathlib import Path\n' + f'POOL_NAME={POOL_NAME!r}\n'
            + '\n'.join(inspect.getsource(fun) for fun in functions)
            + '\nraw=sys.stdin.buffer.read(16385)\nif len(raw)>16384: raise ValueError("oversized OpenZFS request")\n'
            + 'prepare_zfs_data_directory(load_json(raw))\n')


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
        if row is None or not row.startswith(self.pool + ' on ' + path + ' (') or not exact_transport(row, 'zfs'):
            raise ValueError('plain Mac OpenZFS mount differs from the original writable dataset')
        mount = lifecycle.probe.read_mount(path)
        if (mount['source'] != self.pool or mount['filesystem'] != 'zfs' or mount['readonly'] is not False
                or mount['root']['device'] == self.source.stat().st_dev):
            raise ValueError('held descriptor does not identify the original writable OpenZFS dataset')
        return mount

    def attach(self):
        lifecycle = self.lifecycle
        try:
            mount = next(path for path in ('/usr/local/zfs/bin/mount_zfs',
                                            '/Library/Filesystems/zfs.fs/Contents/Resources/mount_zfs') if Path(path).is_file())
            self.tools = {name: administrator_file(path) for name, path in {
                'zfs': '/usr/local/zfs/bin/zfs', 'zpool': '/usr/local/zfs/bin/zpool', 'mount_zfs': mount}.items()}
            # macOS allows the login user to execute system sudo without reading it.
            lifecycle.sudo = str(trusted_path(lifecycle.sudo))
            self.pools_before = self.pool_inventory('zfs-backing-baseline')
        except (OSError, StopIteration, ValueError) as error:
            if lifecycle.case.retained:
                raise ValueError('plain Mac OpenZFS prerequisite command did not release')
            lifecycle.case.block('setup', {'capability': 'native-mac-openzfs', 'problem': str(error)})
        if self.pool in self.pools_before:
            raise ValueError('plain Mac OpenZFS case pool already exists')
        lifecycle.case.add_evidence('zfs-backing-tools', self.tools)
        with self.source.open('xb') as image:
            os.fchmod(image.fileno(), 0o600)
            image.truncate(IMAGE_BYTES)
            info = os.fstat(image.fileno())
            self.source_identity = (info.st_dev, info.st_ino)
        self.verify_source()
        self.mountpoint.mkdir(mode=0o700)
        self.zfs('zfs-backing-format', 'zpool', 'create', '-m', 'legacy', '-o', 'cachefile=none', self.pool, str(self.source))
        self.pool_identity = self.inspect_pool('zfs-backing-formatted', mounted=False)
        self.zfs('zfs-backing-mount', 'mount_zfs', '-o', 'rw', self.pool, str(self.mountpoint))
        mount = self.mounted('zfs-backing-ready')
        self.inspect_pool('zfs-backing-mounted', mounted=True)
        code = administrator_zfs_directory_source()
        request = json_bytes({'owner': lifecycle.owner, 'mount': mount})
        argv = [lifecycle.sudo, '-n', '--', lifecycle.admin, '-I', '-S', '-B', '-c', code]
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
                lifecycle.native(label + '-unmount', [lifecycle.sudo, '-n', '--', '/sbin/umount', path], cleanup=cleanup)
            if mount_record(lifecycle.mounts(label + '-table-unmounted', cleanup=cleanup), path) is not None:
                raise ValueError('plain Mac OpenZFS mount remains active before pool export')
            self.inspect_pool(label + '-unmounted', mounted=False, cleanup=cleanup)
            self.zfs(label + '-export', 'zpool', 'export', self.pool, cleanup=cleanup)
        elif row is not None:
            raise ValueError('plain Mac OpenZFS mount exists without its original pool')
        return (self.pool_inventory(label + '-pools-after', cleanup=cleanup) == self.pools_before
                and lifecycle.detached(label + '-state-after', cleanup=cleanup))
