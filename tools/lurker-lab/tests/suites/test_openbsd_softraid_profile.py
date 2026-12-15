import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.openbsd.openbsd_softraid_case import read_original_profile
from lurker_lab.suites.openbsd.openbsd_softraid_profile import decode_softraid_profile


def native_profile(members, index, level, *, algorithm=2):
    packet = bytearray(4096)
    struct.pack_into('<QI', packet, 0, 0x4d4152436372616d, 6)
    packet[16:32] = bytes(range(1, 17))
    struct.pack_into('<6I', packet, 32, members, index, 1, 512, 0, level)
    packet[96:112] = hashlib.md5(packet[:96], usedforsecurity=False).digest()
    start = 168 + 92 * members
    struct.pack_into('<II', packet, start, 1, 2480)
    struct.pack_into('<III', packet, start + 24, algorithm, 3, 1)
    struct.pack_into('<III', packet, start + 2152, 140, 3, 313)
    packet[start + 2164:start + 2292] = bytes(range(128))
    struct.pack_into('<I', packet, start + 2408, 1)
    packet[start + 8:start + 24] = hashlib.md5(packet[start:start + 2480], usedforsecurity=False).digest()
    return bytes(packet)


class OpenBSDSoftraidProfileTests(unittest.TestCase):
    def test_closed_file_read_requires_the_original_source_inode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image = root / 'image'
            image.write_bytes(bytes(8192) + native_profile(1, 0, 67))
            image.chmod(0o600)
            claim = {'source_parent': str(root), 'source_parent_identity': mount_root_metadata(root.lstat()),
                     'source': storage_source_record(image.lstat())}
            self.assertEqual(read_original_profile(claim)['kdf_rounds'], 313)
            image.rename(root / 'original')
            image.write_bytes((root / 'original').read_bytes())
            image.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'differs from the original file'):
                read_original_profile(claim)

    def test_reads_public_profile_for_both_native_layouts(self):
        first = decode_softraid_profile(native_profile(1, 0, 67), 'softraid')
        second = decode_softraid_profile(native_profile(2, 1, 28), 'raid1c')
        self.assertEqual(first, {'format': 'softraid', 'version': 6, 'volume_uuid': bytes(range(1, 17)).hex(),
                                 'member_count': 1, 'member_index': 0, 'sector_bytes': 512, 'cipher': 'aes-xts',
                                 'key_bits': 512, 'masking_cipher': 'aes-256-ecb', 'key_check': 'hmac-sha1',
                                 'kdf': 'bcrypt-pbkdf', 'kdf_rounds': 313, 'salt_bytes': 128})
        self.assertEqual(second, first | {'format': 'raid1c', 'member_count': 2, 'member_index': 1})

    def test_rejects_wrong_layout_checksum_and_cipher(self):
        valid = native_profile(1, 0, 67)
        bad_invariant = valid[:16] + b'X' + valid[17:]
        bad_crypto = valid[:290] + b'X' + valid[291:]
        for packet in (valid[:-1], bad_invariant, bad_crypto, native_profile(1, 0, 67, algorithm=1),
                       native_profile(2, 1, 28), native_profile(1, 1, 67)):
            with self.subTest(prefix=packet[:16]), self.assertRaises(ValueError):
                decode_softraid_profile(packet, 'softraid')
