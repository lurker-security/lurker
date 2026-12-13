import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import UUID

from lurker_lab.suites.linux_hammer2_identity import decode_hammer2_superblock, hammer2_header_crc
from lurker_lab.suites.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux_mapper_superblock import observe_mapper_superblock
from lurker_lab.suites.linux_ufs_device_fixture import UFS_DEVICE_BYTES, administrator_ufs_device_source, ufs_device_profile


class UfsDeviceFixtureControls(unittest.TestCase):
    def test_hammer2_anonymous_mount_still_requires_the_original_mapper(self):
        path = Path('/dev/dm-0')
        source = '/dev/mapper/lurker_image_test'
        mapper = {'path': str(path), 'name': 'lurker_image_test', 'device': '252:0',
                  'block_device': os.makedev(252, 0), 'bytes': 536870912, 'readonly': False}
        mount = {'filesystem': 'hammer2', 'mount_root': '/', 'readonly': False,
                 'filesystem_device': '0:56', 'source': source}
        block = SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_uid=0, st_dev=17, st_ino=23,
                                st_rdev=mapper['block_device'])
        decode = Mock(return_value={'filesystem': 'hammer2'})
        with (patch.object(Path, 'resolve', return_value=path) as resolve,
              patch.object(os, 'geteuid', return_value=0),
              patch.object(os, 'open', return_value=7) as opening,
              patch.object(os, 'fstat', return_value=block),
              patch.object(os, 'lstat', return_value=block),
              patch.object(os, 'pread', return_value=b'header'),
              patch.object(os, 'close')):
            self.assertEqual(observe_mapper_superblock(mount, mapper, 'hammer2', decode, offset=0, size=512),
                             {'filesystem': 'hammer2', 'device': '252:0'})
            decode.assert_called_once_with(b'header', mapper['bytes'])
            opening.reset_mock()
            for wrong_mount in (mount | {'source': '/dev/mapper/other'},
                                mount | {'filesystem_device': '0:0'},
                                mount | {'filesystem_device': '252:1'}):
                with self.assertRaises(ValueError):
                    observe_mapper_superblock(wrong_mount, mapper, 'hammer2', decode, offset=0, size=512)
            resolve.return_value = Path('/dev/dm-1')
            with self.assertRaises(ValueError):
                observe_mapper_superblock(mount, mapper, 'hammer2', decode, offset=0, size=512)
            opening.assert_not_called()
            resolve.side_effect = (path, Path('/dev/dm-1'))
            with self.assertRaises(ValueError):
                observe_mapper_superblock(mount, mapper, 'hammer2', decode, offset=0, size=512)

    def test_hammer2_header_matches_checksum_and_original_mapper_extent(self):
        data = bytearray(512)
        volume = 512 * 1024**2
        struct.pack_into('<6QI', data, 0, 0x48414d3205172011, 4194304, 71303168, 71303168, 339738624, volume, 2)
        filesystem_id = UUID('b63aa4e6-e2b4-4334-a0fd-f746d2ddcff3')
        data[60] = 1
        data[64:80] = filesystem_id.bytes_le
        struct.pack_into('<Q', data, 192, volume)
        struct.pack_into('<I', data, 508, hammer2_header_crc(data[:508]))
        self.assertEqual(hammer2_header_crc(b'123456789'), 0xe3069283)
        self.assertEqual(decode_hammer2_superblock(bytes(data), volume)['filesystem_id'], str(filesystem_id))
        with self.assertRaisesRegex(ValueError, 'identity or extent'):
            decode_hammer2_superblock(bytes(data), volume - 512)
        data[65] ^= 1
        with self.assertRaisesRegex(ValueError, 'checksum'):
            decode_hammer2_superblock(bytes(data), volume)

    def test_native_fixture_rejects_caller_supplied_devices_before_native_work(self):
        request = {'schema': 1, 'transaction': 'a'*32, 'lock': {}, 'action': 'prepare', 'device': '/dev/vda'}
        routes = [(filesystem, luks_format) for filesystem in ('ufs1', 'btrfs', 'ext4', 'xfs', 'exfat', 'ntfs', 'hammer2', 'zfs', 'apfs')
                  for luks_format in ('luks1', 'luks2', 'tcrypt')]
        for filesystem, luks_format in routes:
            with self.subTest(filesystem=filesystem, luks_format=luks_format):
                program = administrator_ufs_device_source(filesystem=filesystem, luks_format=luks_format)
                compile(program, f'<{filesystem}-device-fixture>', 'exec')
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program],
                                        input=json.dumps(request).encode(), capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, b'')
                self.assertEqual(json.loads(result.stdout)['state'], 'refused')
        with self.assertRaisesRegex(ValueError, 'Unknown owned device fixture filesystem'):
            administrator_ufs_device_source(filesystem='fat32')
        with self.assertRaisesRegex(ValueError, 'Unknown owned device fixture filesystem'):
            administrator_ufs_device_source(filesystem='ufs1', luks_format='unknown')

    def test_ufs2_fixture_freezes_driver_digest_before_accepting_a_request(self):
        digest = 'a' * 64
        for luks_format in ('luks1', 'luks2', 'tcrypt'):
            with self.subTest(luks_format=luks_format):
                program = administrator_ufs_device_source(filesystem='ufs2', luks_format=luks_format,
                                                          ufs2_driver_sha256=digest)
                self.assertIn(f"ufs2_driver_sha256={digest!r}", program)
                self.assertIn('def linux_original_process_absence(', program)
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{}',
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)['state'], 'refused')
        for filesystem, invalid_digest in [('ufs2', None), ('ufs2', 'a' * 63), ('ufs1', digest), ('btrfs', '')]:
            with self.subTest(filesystem=filesystem, digest=invalid_digest), self.assertRaises(ValueError):
                administrator_ufs_device_source(filesystem=filesystem, ufs2_driver_sha256=invalid_digest)

    def test_tcrypt_profile_requires_distinct_original_header_bytes_at_both_ends(self):
        with tempfile.NamedTemporaryFile() as image:
            image.truncate(UFS_DEVICE_BYTES)
            descriptor = image.fileno()
            claim = {'image': image.name, 'source': storage_source_record(os.fstat(descriptor))}
            primary, backup = b'a' * 512, b'b' * 512
            os.pwrite(descriptor, primary, 0)
            with self.assertRaisesRegex(ValueError, 'distinct populated VeraCrypt header regions'):
                ufs_device_profile(claim, luks_format='tcrypt')
            os.pwrite(descriptor, backup, UFS_DEVICE_BYTES - 128 * 1024)
            expected = {'format': 'tcrypt', 'payload_bytes': UFS_DEVICE_BYTES - 256 * 1024,
                        'header_sha256': [hashlib.sha256(header).hexdigest() for header in (primary, backup)]}
            self.assertEqual(ufs_device_profile(claim, luks_format='tcrypt'), expected)
            os.pwrite(descriptor, primary, UFS_DEVICE_BYTES - 128 * 1024)
            with self.assertRaisesRegex(ValueError, 'distinct populated VeraCrypt header regions'):
                ufs_device_profile(claim, luks_format='tcrypt')
