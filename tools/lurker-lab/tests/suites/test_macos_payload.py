import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos_payload import MacImageMountProbe


class MacPayloadMountControls(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.probe = MacImageMountProbe(str(self.root), 'disk10s1', 'f892bf47-0ee8-11ee-be56-0242ac120002')
        self.descriptor = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.descriptor)

    def test_held_descriptor_and_named_mount_match_the_apfs_block_device(self):
        st_dev = os.fstat(self.descriptor).st_dev
        block = SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=st_dev)
        with patch('lurker_lab.suites.macos_payload.os.stat', return_value=block):
            observed = self.probe.identity(str(self.root), self.descriptor)
            self.assertEqual(observed['filesystem'], 'apfs')
            self.assertEqual(observed['root']['device'], st_dev)
            self.assertEqual(observed['source'], '/dev/disk10s1')
            self.assertFalse(observed['readonly'])
            self.probe.same_mount(self.descriptor, observed)

    def test_foreign_descriptor_device_is_rejected(self):
        st_dev = os.fstat(self.descriptor).st_dev
        block = SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=st_dev + 1)
        with patch('lurker_lab.suites.macos_payload.os.stat', return_value=block):
            with self.assertRaisesRegex(ValueError, 'admitted Mac block device'):
                self.probe.identity(str(self.root), self.descriptor)
