"""Check the public projection of the fixed gocryptfs configuration."""

import base64
import json
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.gocryptfs_profile import gocryptfs_create_profile
from lurker_lab.suites.linux_directory_profile import read_linux_directory_profile
from lurker_lab.suites.mount_paths import mount_root_metadata


class GocryptfsProfileTests(unittest.TestCase):
    def setUp(self):
        self.salt = base64.b64encode(bytes(range(32))).decode('ascii')
        self.wrapped = base64.b64encode(bytes(range(64))).decode('ascii')
        self.record = {'Creator': 'gocryptfs v2.7.1', 'Version': 2, 'EncryptedKey': self.wrapped,
                       'ScryptObject': {'Salt': self.salt, 'N': 65536, 'R': 8, 'P': 1, 'KeyLen': 32},
                       'FeatureFlags': ['GCMIV128', 'HKDF', 'DirIV', 'EMENames', 'LongNames', 'Raw64']}

    def test_qualified_profile_reports_parameters_without_key_material(self):
        value = gocryptfs_create_profile(json.dumps(self.record).encode())
        self.assertEqual((value['version'], value['contents_cipher'], value['filename_cipher'], value['scrypt_n']),
                         (2, 'AES-256-GCM', 'EME', 65536))
        self.assertNotIn(self.salt, json.dumps(value))
        self.assertNotIn(self.wrapped, json.dumps(value))

    def test_duplicate_flags_lower_cost_and_malformed_salt_refuse(self):
        changes = ({'FeatureFlags': ['HKDF'] * 6},
                   {'ScryptObject': self.record['ScryptObject'] | {'N': 32768}},
                   {'ScryptObject': self.record['ScryptObject'] | {'Salt': self.salt + '='}})
        for change in changes:
            with self.assertRaises(ValueError):
                gocryptfs_create_profile(json.dumps(self.record | change).encode())

    def test_only_an_owned_private_file_inside_the_admitted_directory_is_read(self):
        with tempfile.TemporaryDirectory() as root:
            vault = Path(root).resolve()
            expected = mount_root_metadata(vault.lstat())
            config = vault / 'gocryptfs.conf'
            original = vault / 'elsewhere'
            original.write_text(json.dumps(self.record))
            original.chmod(0o600)
            config.symlink_to(original)
            with self.assertRaises(OSError):
                read_linux_directory_profile(vault, expected, os.getuid(), os.getgid(), 'gocryptfs')
            config.unlink()
            original.rename(config)
            observed = read_linux_directory_profile(vault, expected, os.getuid(), os.getgid(), 'gocryptfs')
            self.assertEqual(observed['format'], 'gocryptfs')
            config.chmod(0o664)
            with self.assertRaisesRegex(ValueError, 'protected regular file'):
                read_linux_directory_profile(vault, expected, os.getuid(), os.getgid(), 'gocryptfs')
