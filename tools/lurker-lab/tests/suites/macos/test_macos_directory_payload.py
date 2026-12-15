import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.suites.macos.macos_directory_payload import APPLEDOUBLE_PREFIX, SIDECAR, chmod_directory, page_sidecar
from lurker_lab.common.mount_paths import mount_root_metadata


class MacDirectoryPayloadControls(unittest.TestCase):
    def test_preserves_native_appledouble_bytes_without_creating_the_companion(self):
        guard = object()
        directory = MagicMock()
        opened = directory.__enter__.return_value
        fixture = b'\x00\x05\x16\x07\x00\x02\x00\x00' + b'\0' * 4088
        self.assertEqual(fixture[:8], APPLEDOUBLE_PREFIX)
        opened.read.return_value = (fixture, {'sha256': 'recorded'})
        with patch('lurker_lab.suites.macos.macos_directory_payload.PayloadDirectory', return_value=directory) as held:
            self.assertEqual(page_sidecar(guard), {'name': '._page.txt', 'bytes': 4096, 'sha256': 'recorded'})
            held.assert_called_once_with(guard)
            opened.read.assert_called_once_with(SIDECAR)
            opened.create.assert_not_called()
            opened.read.return_value = (b'\x00\x05\x16\x07wrong version', {'sha256': 'recorded'})
            with self.assertRaisesRegex(ValueError, 'AppleDouble v2'):
                page_sidecar(guard)

    def test_chmod_is_checked_again_without_recreating_a_directory(self):
        class PrivateDirectoryControl:
            def __init__(self, descriptor):
                self.descriptor = descriptor

            def check(self, writable=False):
                return mount_root_metadata(os.fstat(self.descriptor))

            def check_descriptor(self, descriptor, writable=False):
                return mount_root_metadata(os.fstat(descriptor))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                control = PrivateDirectoryControl(descriptor)
                first = chmod_directory(control, prepare=True)
                self.assertEqual(first['mode'], 0o750)
                self.assertEqual(first, chmod_directory(control, prepare=False))
                (root / 'chmod-directory').chmod(0o700)
                with self.assertRaisesRegex(ValueError, 'directory mode'):
                    chmod_directory(control, prepare=False)
            finally:
                os.close(descriptor)
