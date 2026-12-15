"""Check the bounded public envelope used by the CryFS metadata case."""

import hashlib
import struct
import unittest

from lurker_lab.suites.directories.directory_profile import CRYFS_MAGIC, cryfs_create_profile


class CryfsProfileTests(unittest.TestCase):
    def test_expected_envelope_records_only_public_parameters_and_digest(self):
        packet = CRYFS_MAGIC + struct.pack('<QQII', 48, 1048576, 4, 8) + bytes(32 + 1056)
        self.assertEqual(cryfs_create_profile(packet),
                         {'format': 'cryfs', 'envelope_version': 1, 'kdf': 'scrypt', 'n': 1048576,
                          'r': 4, 'p': 8, 'salt_bytes': 32, 'config_sha256': hashlib.sha256(packet).hexdigest()})

    def test_changed_version_length_and_kdf_are_refused(self):
        key_data = bytes(32 + 1056)
        packet = CRYFS_MAGIC + struct.pack('<QQII', 48, 1048576, 4, 8) + key_data
        changed = (packet[:-1], packet + b'x', packet.replace(b';1;', b';2;', 1),
                   CRYFS_MAGIC + struct.pack('<QQII', 48, 524288, 4, 8) + key_data,
                   CRYFS_MAGIC + struct.pack('<QQII', 48, 1048576, 8, 4) + key_data,
                   CRYFS_MAGIC + struct.pack('<QQII', 32, 1048576, 4, 8) + key_data)
        for index, invalid in enumerate(changed):
            with self.subTest(index=index), self.assertRaises(ValueError):
                cryfs_create_profile(invalid)
