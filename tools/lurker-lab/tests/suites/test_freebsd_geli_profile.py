"""GELI metadata reader controls; synthetic sectors do not qualify Lurker."""

import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.freebsd.freebsd_geli_profile import decode_geli_smoke_profile, freebsd_geli_image_bytes, read_geli_smoke_profile


IMAGE_BYTES = 536870912


def sector(sector_bytes=4096, image_bytes=IMAGE_BYTES, *, iterations=600000):
    packet = bytearray(512)
    packet[:16] = b'GEOM::ELI\0\0\0\0\0\0\0'
    struct.pack_into('<IIHHHQIBi', packet, 16, 7, 0x200, 22, 256, 0, image_bytes, sector_bytes, 1, iterations)
    packet[47:495] = bytes((index % 251) + 1 for index in range(448))
    return seal(packet)


def seal(packet):
    packet[495:511] = hashlib.md5(packet[:495], usedforsecurity=False).digest()
    return bytes(packet)


class GeliProfileControls(unittest.TestCase):
    def test_keyfile_header_requires_its_own_native_credential_policy(self):
        keyfile = sector(iterations=-1)
        profile = decode_geli_smoke_profile(keyfile, IMAGE_BYTES, credential='keyfile')
        self.assertEqual((profile['kdf'], profile['iterations'], profile['keyslots']), ('keyfile', -1, 1))
        with self.assertRaises(ValueError):
            decode_geli_smoke_profile(keyfile, IMAGE_BYTES)
        for iterations in (0, 600000):
            with self.subTest(iterations=iterations), self.assertRaises(ValueError):
                decode_geli_smoke_profile(sector(iterations=iterations), IMAGE_BYTES, credential='keyfile')

    def test_larger_btrfs_fixture_requires_its_exact_declared_extent(self):
        size = freebsd_geli_image_bytes('btrfs')
        self.assertEqual(size, 4294967296)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'image'
            with path.open('wb') as stream:
                stream.seek(size - 512)
                stream.write(sector(512, size))
            with path.open('rb') as stream:
                profile = read_geli_smoke_profile(stream.fileno(), sector_size=512, expected_bytes=size)
                self.assertEqual(profile['provider_bytes'], size)
                with self.assertRaises(ValueError):
                    read_geli_smoke_profile(stream.fileno(), sector_size=512)

    def test_explicit_512_byte_profile_requires_matching_native_geometry(self):
        profile = decode_geli_smoke_profile(sector(512), IMAGE_BYTES, sector_size=512)
        self.assertEqual(profile['sector_bytes'], 512)
        self.assertEqual(profile['metadata_sector_bytes'], 512)
        with self.assertRaises(ValueError):
            decode_geli_smoke_profile(sector(), IMAGE_BYTES, sector_size=512)
        for size in (0, 1024, '512', True):
            with self.subTest(size=size), self.assertRaises(ValueError):
                decode_geli_smoke_profile(sector(512), IMAGE_BYTES, sector_size=size)

    def test_profile_observation_reports_either_supported_sector_for_case_comparison(self):
        for size in (512, 4096):
            with self.subTest(size=size):
                profile = decode_geli_smoke_profile(sector(size), IMAGE_BYTES, sector_size=None)
                self.assertEqual(profile['sector_bytes'], size)
        with self.assertRaises(ValueError):
            decode_geli_smoke_profile(sector(1024), IMAGE_BYTES, sector_size=None)

    def test_native_layout_projects_only_fixed_public_profile_fields(self):
        packet = sector()
        profile = decode_geli_smoke_profile(packet, IMAGE_BYTES)
        self.assertEqual(profile, {'format': 'geli', 'version': 7, 'flags': 0x200, 'autoresize': True,
            'cipher': 'aes-xts', 'key_bits': 256,
            'sector_bytes': 4096, 'provider_bytes': IMAGE_BYTES, 'metadata_sector_bytes': 512,
            'keyslots': 1, 'kdf': 'pbkdf2', 'iterations': 600000, 'checksum_algorithm': 'md5',
            'metadata_checksum_valid': True, 'invocation_policy_proven': False})
        published = json_bytes(profile)
        self.assertNotIn(packet[47:111].hex().encode(), published)
        self.assertNotIn(packet[111:303].hex().encode(), published)
        self.assertNotIn(packet[495:511].hex().encode(), published)

    def test_other_versions_flags_cipher_cost_keys_and_geometry_are_refused_even_with_a_valid_checksum(self):
        mutations = [(16, '<I', 6), (20, '<I', 0), (20, '<I', 0x202), (24, '<H', 11), (26, '<H', 128), (28, '<H', 18),
                     (30, '<Q', IMAGE_BYTES - 512), (38, '<I', 512), (42, '<B', 3), (43, '<i', 599999)]
        for offset, layout, value in mutations:
            with self.subTest(offset=offset):
                packet = bytearray(sector())
                struct.pack_into(layout, packet, offset, value)
                with self.assertRaises(ValueError):
                    decode_geli_smoke_profile(seal(packet), IMAGE_BYTES)

    def test_changed_encrypted_metadata_is_refused_without_disclosing_its_bytes(self):
        for index in (47, 111, 303, 495):
            packet = bytearray(sector())
            packet[index] ^= 1
            with self.assertRaisesRegex(ValueError, 'checksum does not match'):
                decode_geli_smoke_profile(bytes(packet), IMAGE_BYTES)

    def test_truncated_overlong_or_unbounded_source_is_refused(self):
        for packet, size in ((sector()[:-1], IMAGE_BYTES), (sector() + b'\0', IMAGE_BYTES),
                             (sector(), IMAGE_BYTES + 512), (bytearray(sector()), IMAGE_BYTES), (sector(), True)):
            with self.assertRaises(ValueError):
                decode_geli_smoke_profile(packet, size)

    def test_missing_private_fields_and_nonzero_padding_are_refused(self):
        for start, end in ((47, 111), (111, 303)):
            packet = bytearray(sector())
            packet[start:end] = b'\0' * (end-start)
            with self.assertRaises(ValueError):
                decode_geli_smoke_profile(seal(packet), IMAGE_BYTES)
        packet = bytearray(sector())
        packet[511] = 1
        with self.assertRaises(ValueError):
            decode_geli_smoke_profile(bytes(packet), IMAGE_BYTES)

    def test_held_readonly_image_uses_bounded_positional_reads_and_preserves_the_offset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'image'
            with path.open('wb') as stream:
                stream.truncate(IMAGE_BYTES)
                stream.seek(IMAGE_BYTES - 512)
                stream.write(sector())
            with path.open('rb') as stream:
                stream.seek(123)
                self.assertEqual(read_geli_smoke_profile(stream.fileno()), decode_geli_smoke_profile(sector(), IMAGE_BYTES))
                self.assertEqual(stream.tell(), 123)
                with patch('os.pread', side_effect=[sector(), bytes(512)]):
                    with self.assertRaisesRegex(ValueError, 'changed during read-only'):
                        read_geli_smoke_profile(stream.fileno())
            with path.open('r+b') as stream:
                with self.assertRaises(ValueError):
                    read_geli_smoke_profile(stream.fileno())
            os.link(path, Path(directory) / 'alias')
            with path.open('rb') as stream:
                with self.assertRaises(ValueError):
                    read_geli_smoke_profile(stream.fileno())
