import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.cms_reference import NativeCMS, private_bytes


class CMSReferenceInputTests(unittest.TestCase):
    def test_changed_library_is_refused_before_loading_any_native_code(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'not-a-library'
            path.write_bytes(b'inert native library selection control')
            with patch('lurker_lab.suites.cms_reference.c.CDLL', side_effect=AssertionError('must not load changed bytes')):
                with self.assertRaisesRegex(ValueError, 'frozen input'):
                    NativeCMS(path, '0' * 64, '3.5.4')

    def test_only_bounded_private_regular_inputs_can_supply_reference_credentials(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'credential'
            path.write_bytes(bytes(range(32)))
            path.chmod(0o600)
            self.assertEqual(private_bytes(path, 32), bytes(range(32)))
            with self.assertRaises(ValueError):
                private_bytes(path, 31)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                private_bytes(path, 32)
            path.unlink()
            os.mkfifo(path, mode=0o600)
            with self.assertRaises(ValueError):
                private_bytes(path, 32)

    def test_wrong_reference_key_sizes_and_unbounded_payloads_are_refused(self):
        for data, mode, secret in ((b'input', 'key', bytes(31)), (b'input', 'key', bytes(33)),
                                   (b'input', 'passphrase', b'short'), (b'', 'key', bytes(32)),
                                   (b'input', 'unknown', bytes(32))):
            with self.assertRaises(ValueError):
                NativeCMS.validate(data, mode, secret)
