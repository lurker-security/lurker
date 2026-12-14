"""Verify the private DragonFly disk guard without opening a host device."""

import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites import dragonfly_virtual_partition as virtual


class VirtualPartitionTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.journal = Path(root.name)
        self.guard, self.native = Mock(), Mock()
        self.lease = virtual.DragonFlyVirtualPartition(self.journal, self.native, Mock(), self.guard)
        self.enterContext(patch.object(virtual, 'root_path', side_effect=lambda path, **kw: Path(path)))
        self.lease.image.touch(mode=0o600)
        os.truncate(self.lease.image, virtual.VIRTUAL_DISK_BYTES)
        self.original = self.lease.image_record()
        self.disk = '/dev/vn4'
        self.nodes = [Path(self.disk), Path('/dev/vn6')]
        self.enterContext(patch.object(Path, 'iterdir', return_value=self.nodes))
        self.disks = self.enterContext(patch.object(virtual, 'dragonfly_disk_output', return_value='vn6 vn4'))
        self.refs = self.enterContext(patch.object(virtual, 'active_references', return_value={'processes': []}))
        self.read = self.enterContext(patch.object(virtual, 'read_dragonfly_vnode', side_effect=self.read_node))

    def read_node(self, path):
        unit = int(path[-1])
        name = os.fsencode(self.lease.image) if unit == 4 else b''
        return unit, 1, struct.pack('@i1024s4xI4xQ', unit, name, self.original['device'] & 0xffffffff,
                                    self.original['inode'])

    def test_unexpected_user_missing_unit_or_duplicate_vnode_prevents_release(self):
        self.lease.verify_image(self.original, self.disk)
        with self.assertRaisesRegex(ValueError, 'attachment'):
            self.lease.verify_image(self.original)
        self.refs.return_value = {'processes': [99]}
        with self.assertRaisesRegex(ValueError, 'open'):
            self.lease.verify_image(self.original, self.disk)
        self.disks.return_value += ' vn7'
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.lease.verify_image(self.original, self.disk)
        self.disks.return_value = 'vn6 vn4'
        self.read.side_effect = lambda path: self.read_node(self.disk)
        with self.assertRaisesRegex(ValueError, 'attachment'):
            self.lease.verify_image(self.original, self.disk)
        self.assertTrue(self.lease.image.exists())

    def test_changed_image_or_non_vnode_refuses_before_native_access(self):
        for source in ('/dev/ad0', '/dev/vn4s1', '/dev/vn4/../ad0', '/dev/vn04'):
            with self.assertRaisesRegex(ValueError, 'one native vnode'):
                self.lease.observe(source, self.original, 'a' * 32)
        self.lease.image.rename(self.journal / 'old')
        self.lease.image.touch(mode=0o600)
        os.truncate(self.lease.image, virtual.VIRTUAL_DISK_BYTES)
        with self.assertRaisesRegex(ValueError, 'source changed'):
            self.lease.attach(self.original, 'a' * 32)
        self.native.assert_not_called()
        self.read.assert_not_called()

    def test_busy_partition_stops_before_detach_or_unlink(self):
        partition = {'disk': self.disk, 'image': self.original, 'partition_uuid': 'a' * 32}
        with (patch.object(self.lease, 'observe', return_value=partition),
              patch.object(virtual, 'dragonfly_partition_use', side_effect=ValueError('busy')),
              patch.object(os, 'open') as opened, self.assertRaisesRegex(ValueError, 'busy')):
            self.lease.retire(partition)
        opened.assert_not_called()
        self.assertEqual(self.lease.image_record(), self.original)

    def test_changed_vnode_binding_stops_descriptor_detach(self):
        partition = {'disk': self.disk, 'image': self.original, 'partition_uuid': 'a' * 32,
                     'disk_node': {'device': 1, 'inode': 2, 'rdev': 3}}
        node = Mock(st_dev=1, st_ino=2, st_rdev=3)
        with (patch.object(self.lease, 'observe', return_value=partition),
              patch.object(virtual, 'dragonfly_partition_use'), patch.object(os, 'open', return_value=7),
              patch.object(os, 'close'), patch.object(os, 'fstat', return_value=node),
              patch.object(virtual.fcntl, 'ioctl', return_value=0) as ioctl, self.assertRaisesRegex(ValueError, 'original')):
            self.lease.retire(partition)
        self.assertEqual([call.args[1] for call in ioctl.call_args_list], [0xc4184606])
        self.assertTrue(self.lease.image.exists())
