"""Keep cleanup confined to the original disposable Mac APFS image."""

import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from lurker_lab.suites.macos.macos_plain_apfs import MacPlainAPFSImage


class MacPlainAPFSControls(unittest.TestCase):
    def setUp(self):
        self.lifecycle = Mock(before={'images': [], 'disks': {'all': ['disk0']}})
        self.image = MacPlainAPFSImage(self.lifecycle, Path('/private/work/payload'))
        self.image.verify_source = Mock()

    def test_retire_refuses_an_attachment_without_the_original_image_path(self):
        self.lifecycle.inventory.return_value = {'images': [{'image': '/foreign.dmg'}]}
        with self.assertRaisesRegex(ValueError, 'does not own one new attachment'):
            self.image.retire('test-retire', cleanup=True)
        self.lifecycle.native.assert_not_called()

    def test_retire_confirms_the_original_mounted_carrier_before_detach(self):
        self.lifecycle.inventory.return_value = {'images': [{'image': str(self.image.source)}]}
        self.lifecycle.detached.return_value = True
        self.image.original = {'mount': {'carrier': '/dev/disk7'}}
        self.image.observe = Mock(return_value=self.image.original)
        with patch('lurker_lab.suites.macos.macos_plain_apfs.image_topology', return_value={'carrier': '/dev/disk8'}):
            with self.assertRaisesRegex(ValueError, 'changed its carrier'):
                self.image.retire('test-retire', cleanup=True)
        self.lifecycle.native.assert_not_called()
        with patch('lurker_lab.suites.macos.macos_plain_apfs.image_topology', return_value={'carrier': '/dev/disk7'}):
            self.assertTrue(self.image.retire('test-retire', cleanup=True))
        self.lifecycle.native.assert_called_once_with('test-retire-detach', ['/usr/bin/hdiutil', 'detach', '/dev/disk7'], cleanup=True)
