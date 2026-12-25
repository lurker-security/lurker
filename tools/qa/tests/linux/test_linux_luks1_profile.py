import json
import os
import struct
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_luks1_profile import decode_luks1_profile, read_luks1_profile


def header(cipher):
    packet = bytearray(592)
    packet[:8] = b'LUKS\xba\xbe\x00\x01'
    packet[8:8 + len(cipher)] = cipher.encode('ascii')
    packet[40:51] = b'xts-plain64'
    packet[72:78] = b'sha512'
    struct.pack_into('>II', packet, 104, 4096, 64)
    packet[112:164] = b'p' * 52
    struct.pack_into('>I', packet, 164, 50000)
    packet[168:204] = b'12345678-9abc-def0-1234-56789abcdef0'
    struct.pack_into('>II', packet, 208, 0x00AC71F3, 140000)
    packet[216:248] = b's' * 32
    struct.pack_into('>II', packet, 248, 8, 4000)
    for offset in range(256, 592, 48):
        struct.pack_into('>I', packet, offset, 0x0000DEAD)
    return packet


class LinuxLuks1ProfileControls(unittest.TestCase):
    def test_dragonfly_requires_sha256_and_permits_padding_after_the_uuid(self):
        packet = header('aes')
        with self.assertRaises(ValueError):
            decode_luks1_profile(bytes(packet), 536870912, 'aes', system='DragonFly')
        packet[72:78] = b'sha256'
        packet[205:208] = b'pad'
        result = decode_luks1_profile(bytes(packet), 536870912, 'aes', system='DragonFly')
        self.assertEqual(result['kdf_hash'], 'sha256')
        self.assertEqual(result['uuid'], '12345678-9abc-def0-1234-56789abcdef0')
        self.assertNotIn('pad', json.dumps(result))
        with self.assertRaises(ValueError):
            decode_luks1_profile(bytes(packet), 536870912, 'aes')
        packet[20] = 0xff
        with self.assertRaises(ValueError):
            decode_luks1_profile(bytes(packet), 536870912, 'aes', system='DragonFly')

    def test_each_native_cipher_projects_only_observable_profile_fields(self):
        for cipher in ('aes', 'serpent', 'twofish'):
            with self.subTest(cipher=cipher):
                result = decode_luks1_profile(bytes(header(cipher)), 536870912, cipher)
                self.assertEqual(result['cipher'], cipher + '-xts-plain64')
                self.assertEqual((result['key_bits'], result['sector_bytes'], result['keyslots']), (512, 512, 1))
                self.assertEqual((result['kdf'], result['kdf_hash'], result['pbkdf2_iterations']), ('pbkdf2', 'sha512', 140000))
                self.assertFalse(result['invocation_policy_proven'])
                for value in ('salt', 'secret', 'verifier', 'pppp', 'ssss'):
                    self.assertNotIn(value, json.dumps(result))

    def test_wrong_format_cipher_digest_slot_and_extent_refuse(self):
        for offset in (7, 8, 40, 72, 105, 111, 168, 210, 250, 254, 258):
            packet = header('aes')
            packet[offset] ^= 0xff
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode_luks1_profile(bytes(packet), 536870912, 'aes')
        for offset in (164, 212):
            packet = header('aes')
            struct.pack_into('>I', packet, offset, 999)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode_luks1_profile(bytes(packet), 536870912, 'aes')
        with self.assertRaises(ValueError):
            decode_luks1_profile(bytes(header('serpent')), 536870912, 'twofish')

    def test_held_regular_file_is_read_twice_and_refuses_a_changed_header(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(header('aes'))
            stream.truncate(536870912)
            stream.flush()
            self.assertEqual(read_luks1_profile(stream.fileno(), cipher='aes')['payload_offset'], 2097152)
            raw = os.pread(stream.fileno(), 592, 0)
            with patch('os.pread', side_effect=(raw, raw[:-1] + b'X')):
                with self.assertRaisesRegex(ValueError, 'metadata changed'):
                    read_luks1_profile(stream.fileno(), cipher='aes')

    def test_only_a_mounted_payload_can_change_image_times_between_header_reads(self):
        from lurker_lab.suites.linux.linux_storage_identity import read_storage_luks_profile

        with tempfile.TemporaryFile() as stream:
            stream.write(header('aes'))
            stream.truncate(536870912)
            stream.flush()
            descriptor = stream.fileno()
            read = os.pread

            def writeback(fd, size, offset):
                os.pwrite(fd, b'x', 4 * 1024 * 1024)
                stamp = os.fstat(fd).st_mtime_ns + 1000000000
                os.utime(fd, ns=(stamp, stamp))
                return read(fd, size, offset)

            with patch('os.pread', side_effect=writeback):
                with self.assertRaisesRegex(ValueError, 'image changed'):
                    read_luks1_profile(descriptor, cipher='aes')
                self.assertEqual(read_storage_luks_profile(descriptor, 'luks1')[1]['payload_offset'], 2097152)
            raw = read(descriptor, 592, 0)
            with patch('os.pread', side_effect=(raw, raw[:-1] + b'X')), self.assertRaisesRegex(ValueError, 'metadata changed'):
                read_storage_luks_profile(descriptor, 'luks1')

    def test_dragonfly_partition_uses_its_exact_aligned_extent(self):
        packet = header('aes')
        packet[72:78] = b'sha256'
        size = 1071627776
        with self.assertRaises(ValueError):
            decode_luks1_profile(bytes(packet), size, 'aes', system='DragonFly')
        for invalid in (size - 1, 1 << 63):
            with self.assertRaises(ValueError):
                decode_luks1_profile(bytes(packet), invalid, 'aes', system='DragonFly', source_kind='partition')
        result = decode_luks1_profile(bytes(packet), size, 'aes', system='DragonFly', source_kind='partition')
        self.assertEqual(result['payload_offset'] + result['payload_bytes'], size)
        struct.pack_into('>I', packet, 104, 32769)
        with self.assertRaisesRegex(ValueError, 'native partition limit'):
            decode_luks1_profile(bytes(packet), size, 'aes', system='DragonFly', source_kind='partition')
