"""Exercise the isolated Y07 partition program without native disk operations."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.dragonfly.dragonfly_plain_partition import administrator_dragonfly_plain_partition_source
from lurker_lab.suites.dragonfly.dragonfly_preferences_observer import administrator_preferences_observer_source
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


def program(source):
    scope = {}
    exec(compile(source.rsplit('\ntry:\n', 1)[0], 'DragonFly fixture', 'exec'), scope)
    return scope


class DragonFlyRebootPartitionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.transaction = 'a' * 32
        self.backing = self.base / self.transaction / 'backing'
        self.marker = self.base / 'from'
        self.marker.write_text('first')
        self.boot = 'first'
        self.request = {'schema': 1, 'lock': {'uid': os.getuid(), 'host_id': 'dragonflybsd', 'boot': 'first'},
                        'assignment': {}, 'transaction': self.transaction}
        self.partition = {'source': '/dev/ad2s1', 'serial': 'original',
                          'disk_node': {'device': 1, 'inode': 2, 'rdev': 3}, 'node': {'device': 1, 'inode': 4, 'rdev': 5}}
        self.commands = []
        self.scope = program(administrator_dragonfly_plain_partition_source(allow_reboot=True))
        self.scope.update(DRAGONFLY_PLAIN_HAMMER2_BASE=str(self.base), pkg_boot_identity=lambda: self.boot,
                          guard_owner=lambda owner, *, allow_confirmed_reboot: owner if allow_confirmed_reboot else None,
                          dragonfly_assigned_partition=lambda assignment: self.partition, dragonfly_partition_use=Mock(),
                          dragonfly_fixture_queries=Mock(), dragonfly_storage_read=self.native,
                          dragonfly_disk_output=Mock(return_value=''), parse_mounts=Mock(return_value=[]),
                          root_path=lambda path, *a, **kw: self.marker if str(path).endswith('/from') else Path(path))

    def native(self, query, argv):
        self.commands.append(argv[0])
        identity = '12345678-1111-2222-3333-123456789012'
        if argv[0] == '/sbin/newfs_hammer2':
            return f'PFS "DATA"\n clid {identity}\n fsid {identity}\n'
        if argv[0] == '/sbin/umount':
            self.unmount()
        if argv[0] == '/sbin/mount':
            self.backing.rename(self.base / 'underlay')
            volume = self.base / 'volume'
            volume.mkdir(exist_ok=True)
            volume.chmod(0o755)
            volume.rename(self.backing)
        return identity

    def unmount(self):
        self.backing.rename(self.base / 'volume')
        (self.base / 'underlay').rename(self.backing)

    def operation(self, action):
        return self.scope['dragonfly_plain_partition_operation'](self.request | {'action': action}, allow_reboot=True)

    def test_all_real_reboot_mountpoints_fit_dragonfly_statfs(self):
        paths = program(administrator_preferences_observer_source(allow_confirmed_reboot=True))
        points = set()
        for engine in DIRECTORY_ENGINES:
            _, point = paths['dragonfly_preferences_paths'](self.transaction + '-' + engine)
            self.assertLess(len(os.fsencode(point)), 80)
            points.add(point)
        self.assertEqual(len(points), len(DIRECTORY_ENGINES))

    def test_three_engine_paths_and_one_reopen_without_formatting(self):
        # Simulate only the root uid of the unprivileged test's fake DATA mount.
        metadata = self.scope['mount_root_metadata']
        self.scope['mount_root_metadata'] = lambda info: metadata(info) | (
            {'uid': 0} if info.st_mode == 0o40755 else {})
        first = self.operation('prepare')
        self.assertEqual(self.operation('observe'), first)
        paths = program(administrator_preferences_observer_source(allow_confirmed_reboot=True))
        paths['DRAGONFLY_PLAIN_HAMMER2_BASE'] = str(self.base)
        for engine in DIRECTORY_ENGINES:
            vault, point = paths['dragonfly_preferences_paths'](self.transaction + '-' + engine)
            self.assertEqual(str(vault.parent), first['engines'][engine]['directory']['path'])
            self.assertEqual(str(point.parent), first['engines'][engine]['payload']['path'])
        with self.assertRaises(ValueError):
            paths['dragonfly_preferences_paths'](self.transaction + '-../../other')
        self.unmount()
        with self.assertRaises(ValueError):
            self.operation('reopen')
        self.boot = 'second'
        self.marker.write_text('wrong')
        with self.assertRaises(ValueError):
            self.operation('reopen')
        self.marker.write_text('first')
        self.partition['serial'] = 'different'
        with self.assertRaises(ValueError):
            self.operation('reopen')
        self.partition['serial'] = 'original'
        self.partition['node']['inode'] += 1
        parent = Path(first['engines']['cryptomator']['payload']['path'])
        changed = parent.with_name('saved')
        parent.rename(changed)
        parent.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.operation('reopen')
        self.assertEqual(self.commands.count('/sbin/mount'), 1)
        parent.rmdir()
        changed.rename(parent)
        second = self.operation('reopen')
        self.assertEqual(second['boot'], 'second')
        self.assertEqual(self.operation('observe'), second)
        with self.assertRaises(ValueError):
            self.operation('reopen')
        self.assertEqual(self.commands.count('/sbin/newfs_hammer2'), 1)
        self.assertEqual(self.commands.count('/sbin/mount'), 2)
        second['engines']['cryfs']['directory']['inode'] += 1
        self.assertFalse(self.scope['same_reopened_assignment'](first, second))

    def test_ordinary_partition_rejects_reboot_action(self):
        with self.assertRaises(ValueError):
            self.scope['dragonfly_plain_partition_operation'](self.request | {'action': 'reopen'})

    def virtual_fixture(self):
        def mounts(_):
            return [{'target': str(self.backing)}] if (self.base / 'underlay').exists() else []

        metadata = self.scope['mount_root_metadata']
        self.scope['mount_root_metadata'] = lambda info: metadata(info) | (
            {'uid': 0} if info.st_mode == 0o40755 else {})
        self.partition.update(disk='/dev/vn4', source='/dev/vn4s1', medium='virtual-disk',
                              image={'inode': 44}, partition_uuid='b' * 32)
        self.partition.pop('serial')
        lease = Mock()
        lease.create.return_value = self.partition
        lease.observe.side_effect = lambda disk, image, identity: self.partition
        self.scope.update(DragonFlyVirtualPartition=Mock(return_value=lease), parse_mounts=mounts,
                          dragonfly_assigned_partition=Mock(side_effect=AssertionError('unexpected assigned device')),
                          active_references=Mock(return_value={'processes': []}))
        return lease

    def virtual_operation(self, action):
        return self.scope['dragonfly_plain_partition_operation'](
            self.request | {'action': action, 'assignment': None}, allow_reboot=True, virtual_disk=True)

    def test_reopen_reattaches_only_the_original_private_image_without_formatting(self):
        lease = self.virtual_fixture()
        first = self.virtual_operation('prepare')
        self.assertEqual(self.virtual_operation('observe'), first)
        self.unmount()
        with self.assertRaisesRegex(ValueError, 'confirmed handoff'):
            self.virtual_operation('reopen')
        self.boot = 'second'
        lease.verify_image.side_effect = ValueError('old binding')
        with self.assertRaisesRegex(ValueError, 'old binding'):
            self.virtual_operation('reopen')
        lease.attach.assert_not_called()
        lease.verify_image.side_effect = None
        self.partition = self.partition | {'disk': '/dev/vn5', 'source': '/dev/vn5s1',
                                           'node': {'device': 8, 'inode': 9, 'rdev': 10}}
        lease.attach.return_value = self.partition
        second = self.virtual_operation('reopen')
        lease.attach.assert_called_once_with({'inode': 44}, 'b' * 32)
        self.assertTrue(self.scope['same_reopened_assignment'](first, second))
        self.assertEqual(self.commands.count('/sbin/newfs_hammer2'), 1)
        self.assertEqual(self.commands.count('/sbin/mount'), 2)
        self.assertEqual(self.virtual_operation('observe'), second)
        self.assertEqual(self.virtual_operation('retire')['released_partition'], self.partition)
        lease.retire.assert_called_once_with(self.partition)

    def test_changed_image_or_assignment_refuses_before_second_mount(self):
        lease = self.virtual_fixture()
        with self.assertRaises(ValueError):
            self.scope['dragonfly_plain_partition_operation'](
                self.request | {'action': 'prepare'}, allow_reboot=True, virtual_disk=True)
        lease.create.assert_not_called()
        self.virtual_operation('prepare')
        self.unmount()
        self.boot = 'second'
        lease.attach.return_value = self.partition | {'image': {'inode': 45}}
        with self.assertRaisesRegex(ValueError, 'original GPT'):
            self.virtual_operation('reopen')
        self.assertEqual(self.commands.count('/sbin/mount'), 1)
        with self.assertRaisesRegex(ValueError, 'confirmed handoff'):
            self.virtual_operation('reopen')
        self.assertEqual(lease.attach.call_count, 1)

    def test_private_disk_refuses_low_space_or_a_live_mount_user(self):
        lease = self.virtual_fixture()
        with patch('os.statvfs', return_value=Mock(f_bavail=1, f_frsize=4096)):
            blocked = self.virtual_operation('prepare')
            self.assertEqual((blocked['status'], blocked['available_bytes']), ('blocked', 4096))
            self.assertEqual(blocked['required_bytes'], 1026 * 1024**2)
        lease.create.assert_not_called()
        self.virtual_operation('prepare')
        self.scope['active_references'].return_value = {'processes': [3]}
        with self.assertRaisesRegex(ValueError, 'remaining process'):
            self.virtual_operation('retire')
        self.assertNotIn('/sbin/umount', self.commands)
        lease.retire.assert_not_called()
