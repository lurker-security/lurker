"""Exercise the isolated Y07 partition program without native disk operations."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from lurker_lab.suites.dragonfly_plain_partition import administrator_dragonfly_plain_partition_source
from lurker_lab.suites.dragonfly_preferences_observer import administrator_preferences_observer_source
from lurker_lab.suites.qualification_scope import DIRECTORY_ENGINES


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
        if argv[0] == '/sbin/mount':
            self.backing.rename(self.base / 'underlay')
            volume = self.base / 'volume'
            volume.mkdir(exist_ok=True)
            volume.chmod(0o755)
            volume.rename(self.backing)
        return identity

    def operation(self, action):
        return self.scope['dragonfly_plain_partition_operation'](self.request | {'action': action}, allow_reboot=True)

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
        self.backing.rename(self.base / 'volume')
        (self.base / 'underlay').rename(self.backing)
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
