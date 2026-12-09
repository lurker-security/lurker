import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.macos_directory_payload import APPLEDOUBLE, SIDECAR, chmod_directory
from lurker_lab.suites.mount_paths import mount_root_metadata


class MacDirectoryPayloadControls(unittest.TestCase):
    def test_appledouble_data_has_version_two_magic_for_the_fixed_page_sidecar(self):
        self.assertEqual(SIDECAR, '._page.txt')
        self.assertEqual(len(APPLEDOUBLE), 26)
        self.assertEqual(APPLEDOUBLE[:8], b'\x00\x05\x16\x07\x00\x02\x00\x00')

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
