"""Observe the native OpenZFS volume inside an Apple or VeraCrypt image."""

import os
from pathlib import Path
import stat

from .macos_guard import trusted_path
from .macos_guardian_evidence import mount_record, private_session, registry_sessions, session_path
from .macos_image_case import DISKUTIL, image_identity
from lurker_lab.common.formats.macos_images import WHOLE, native_plist
from .macos_plain_zfs import (macos_zfs_disk_identity, macos_zfs_inventory, macos_zfs_mount_source,
                              verified_zpool_creator, verify_macos_zfs_dataset_device)
from lurker_lab.common.recipes.pkg_inputs import administrator_file


class MacZFSVault:
    def __init__(self, lifecycle):
        self.lifecycle = lifecycle
        self.baseline = None

    def query(self, label, tool, *args, cleanup=False):
        path, digest = self.tools[tool]
        executable, _ = administrator_file(path, digest)
        return self.lifecycle.native(label, [self.sudo, '-n', '--', executable, *args], cleanup=cleanup).decode('ascii')

    def pools(self, label, *, cleanup=False):
        return macos_zfs_inventory(self.query(label, 'zpool', 'list', '-H', '-o', 'name,guid', cleanup=cleanup))

    def mounts(self, label, *, cleanup=False):
        return self.lifecycle.native(label, ['/sbin/mount'], cleanup=cleanup).decode('utf-8')

    def prepare(self):
        lifecycle = self.lifecycle
        try:
            self.sudo = str(trusted_path(lifecycle.sudo))
            mount = next(path for path in ('/usr/local/zfs/bin/mount_zfs',
                                           '/Library/Filesystems/zfs.fs/Contents/Resources/mount_zfs') if Path(path).is_file())
            paths = {name: '/usr/local/zfs/bin/' + name for name in ('zfs', 'zpool', 'zdb')}
            self.tools = {name: administrator_file(path) for name, path in (paths | {'mount_zfs': mount}).items()}
            self.tools['creator'] = verified_zpool_creator(lifecycle, self.tools['zpool'])
            pools = self.pools('zfs-before-pools')
        except (OSError, StopIteration, ValueError) as error:
            if lifecycle.case.retained:
                raise ValueError('Mac OpenZFS prerequisite command did not release') from error
            lifecycle.case.block('setup', {'capability': 'native-mac-openzfs', 'problem': str(error)})
        self.baseline = pools, registry_sessions(), sorted(self.mounts('zfs-before-mounts').splitlines())
        lifecycle.case.add_evidence('native-openzfs-tools', self.tools)
        lifecycle.case.check('native-openzfs-tools-ready', True)

    def detached(self, label, *, cleanup=False):
        if self.baseline is None:
            return True
        pools, sessions, mounts = self.baseline
        return (self.pools(label + '-pools', cleanup=cleanup) == pools and registry_sessions() == sessions
                and sorted(self.mounts(label + '-mounts', cleanup=cleanup).splitlines()) == mounts)

    def observe(self, label, inventory, image, extent_bytes, *, auxiliary=None, cleanup=False):
        lifecycle = self.lifecycle
        apple = auxiliary is None
        file = Path(image).resolve(strict=True)
        image_id = image_identity(file, lifecycle.identity.uid)
        if not lifecycle.source_unchanged() or (apple and (file != lifecycle.source or image_id != lifecycle.source_identity)):
            raise ValueError('OpenZFS does not have its original encrypted source')

        pools, sessions, _ = self.baseline
        journal = session_path(lifecycle.source_identity)
        if journal.name in sessions or registry_sessions() != sorted([*sessions, journal.name]):
            raise ValueError('OpenZFS requires one new private session for the original image')
        record = private_session(journal)
        device = record.get('native_device')
        capacity = self.virtual_disk_bytes(label, inventory, image, device, extent_bytes, cleanup=cleanup)
        target = lifecycle.mountpoint
        row = mount_record(self.mounts(label + '-table', cleanup=cleanup), target)
        mount = lifecycle.probe.read_mount(target)
        expected = {'source': str(lifecycle.source), 'source_dev': lifecycle.source_identity[0],
                    'source_ino': lifecycle.source_identity[1], 'apple': apple, 'image': str(file),
                    'image_dev': image_id[0], 'image_ino': image_id[1], 'readonly': False, 'pid': 0,
                    'kind': 'Zfs', 'mountpoint': target, 'mount_identity': row,
                    'mount_dev': mount['root']['device'], 'auxiliary_mount': auxiliary or ''}
        if any(record.get(name) != value for name, value in expected.items()):
            raise ValueError('OpenZFS session does not match the original encrypted image and mount')
        if record.get('zfs_create') is not None:
            raise ValueError('OpenZFS session still has an unresolved creation intent')
        pool = record['zfs_pool']
        if not isinstance(pool, dict) or set(pool) != {'name', 'guid', 'vdev_guid'} or pool['name'] in pools:
            raise ValueError('OpenZFS session does not identify one new private pool')

        def output(tool, *args):
            return self.query(label + '-' + tool + '-' + args[0].lstrip('-') + ('-guid' if '-g' in args else ''),
                              tool, *args, cleanup=cleanup)

        fs = macos_zfs_disk_identity(pool['name'], device, capacity, output)
        if ((fs['pool_guid'], fs['vdev_guid']) != (pool['guid'], pool['vdev_guid'])
                or self.pools(label + '-inventory', cleanup=cleanup) != pools | {pool['name']: pool['guid']}):
            raise ValueError('OpenZFS imported pool changed its original identity')
        source = macos_zfs_mount_source(pool['name'], target, row)
        if (mount['source'] != source or mount['filesystem'] != 'zfs' or mount['readonly'] is not False
                or mount['root']['device'] == lifecycle.source_identity[0]):
            raise ValueError('OpenZFS held descriptor is outside the original writable dataset')
        if source != pool['name']:
            details = lifecycle.native(label + '-dataset', [DISKUTIL, 'info', '-plist', source], cleanup=cleanup)
            verify_macos_zfs_dataset_device(pool['name'], target, source, details)
        if (image_identity(file, lifecycle.identity.uid) != image_id or not lifecycle.source_unchanged()
                or private_session(journal) != record or lifecycle.probe.read_mount(target) != mount):
            raise ValueError('OpenZFS source, session or descriptor changed during observation')
        filesystem = {name: fs[name] for name in ('pool_guid', 'dataset_guid', 'vdev_guid', 'filesystem_bytes')}
        return {'descriptor': mount, 'filesystem': filesystem | {'pool': pool['name']}, 'provider': str(file),
                'provider_identity': image_id, 'device': device, 'device_bytes': capacity}

    def virtual_disk_bytes(self, label, inventory, image, device, extent_bytes, *, cleanup):
        before = self.lifecycle.before
        images = inventory['images']
        selected = [row for row in images if row['image'] == image]
        if len(selected) != 1 or [row for row in images if row['image'] != image] != before['images']:
            raise ValueError('OpenZFS requires one new attachment of the original image')
        devices = {row['device'] for row in selected[0]['devices']}
        roots = [node for node in devices if WHOLE.fullmatch(node)]
        if len(roots) != 1 or device not in devices or any(
            node.removeprefix('/dev/') in before['disks']['all'] for node in devices
        ):
            raise ValueError('OpenZFS vdev is outside the original virtual disk')
        root = roots[0]
        native = {row['DeviceIdentifier']: row for row in inventory['disks']['disks']}
        if native[root.removeprefix('/dev/')]['Size'] != extent_bytes:
            raise ValueError('OpenZFS virtual disk geometry differs from the encrypted image')
        packet = self.lifecycle.native(label + '-disk', [DISKUTIL, 'info', '-plist', device], cleanup=cleanup)
        disk = native_plist(packet)
        info = os.lstat(device)
        size = disk.get('Size')
        if (not stat.S_ISBLK(info.st_mode) or not info.st_rdev or disk.get('DeviceNode') != device
                or disk.get('WholeDisk') is not (device == root)
                or disk.get('ParentWholeDisk') != root.removeprefix('/dev/')
                or type(size) is not int or not 0 < size <= extent_bytes):
            raise ValueError('OpenZFS native vdev is outside the original virtual disk geometry')
        return size
