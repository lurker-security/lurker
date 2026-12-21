from itertools import product
import struct
import unittest
import uuid

from lurker_lab.suites.linux.linux_userspace_file import (OPERATION, RAW_BYTES, decode_fat32_boot_sector, decode_raw_btrfs,
                                                  linux_userspace_file_recipe)
from lurker_lab.suites.planning.catalog import LINUX, key_for
from lurker_lab.suites.planning.qualification_scope import storage_scope_keys
from lurker_lab.suites.worker import required_capabilities


class UserspaceFileTests(unittest.TestCase):
    def test_raw_btrfs_requires_the_primary_single_device_superblock_within_the_image(self):
        packet = bytearray(4096)
        fsid = uuid.UUID('901c9cc5-ada2-4bbe-bf10-2ab88721c7e1')
        packet[0x20:0x30] = fsid.bytes
        struct.pack_into('<Q', packet, 0x30, 65536)
        packet[0x40:0x48] = b'_BHRfS_M'
        struct.pack_into('<QQQQII', packet, 0x70, RAW_BYTES, 1024**2, 6, 1, 4096, 16384)
        self.assertEqual(decode_raw_btrfs(bytes(packet), RAW_BYTES), {'filesystem': 'btrfs', 'uuid': str(fsid),
                         'volume_bytes': RAW_BYTES, 'devices': 1, 'sector_bytes': 4096, 'node_bytes': 16384})
        for offset, value in ((0x30, 0), (0x70, RAW_BYTES + 4096), (0x88, 2)):
            invalid = bytearray(packet)
            struct.pack_into('<Q', invalid, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode_raw_btrfs(bytes(invalid), RAW_BYTES)

    def test_fat32_geometry_requires_a_valid_root_and_enough_entries_for_each_cluster(self):
        packet = bytearray(512)
        packet[510:] = b'\x55\xaa'
        packet[82:90] = b'FAT32   '
        packet[66] = 0x29
        struct.pack_into('<HBHBHHBH', packet, 11, 512, 8, 32, 2, 0, 0, 0xf8, 0)
        struct.pack_into('<IIHHI', packet, 32, 1048000, 1024, 0, 0, 2)
        struct.pack_into('<I', packet, 67, 1539)
        self.assertEqual(decode_fat32_boot_sector(bytes(packet), RAW_BYTES), {'filesystem': 'fat32',
                         'filesystem_id': '00000603', 'filesystem_bytes': 536576000, 'sector_bytes': 512,
                         'cluster_bytes': 4096, 'fat_count': 2, 'fat_sectors': 1024, 'root_cluster': 2})
        for offset, value in ((32, 1000), (36, 10), (44, 1)):
            invalid = bytearray(packet)
            struct.pack_into('<I', invalid, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode_fat32_boot_sector(bytes(invalid), RAW_BYTES)

    def test_v01_uses_the_scoped_login_user_route_and_all_three_payload_phases(self):
        for filesystem in ('btrfs', 'ext4', 'xfs', 'exfat', 'ntfs', 'fat32'):
            with self.subTest(filesystem=filesystem):
                recipe = linux_userspace_file_recipe('debian', filesystem)
                self.assertEqual(recipe['operation'], OPERATION)
                self.assertIn(recipe['key'], storage_scope_keys('debian'))
                self.assertEqual(required_capabilities(recipe), {'host.linux-filesystem', 'fuse.device-access', 'kernel.module.fuse'})
                assertions = [step['id'] for step in recipe['assertions']]
                self.assertIn('namespace-payload-move-file-between-parents', assertions)
                self.assertEqual([name for name in assertions if name.endswith('-filesystem-match')],
                                 ['write-filesystem-match', 'append-filesystem-match', 'verify-filesystem-match'])
                self.assertLess(assertions.index('unrelated-access-denied'), assertions.index('verify-close-exit'))

    def test_each_linux_host_has_distinct_recipes_for_all_stable_login_user_vaults(self):
        filesystems = ('btrfs', 'ext4', 'xfs', 'exfat', 'ntfs', 'fat32')
        keys = set()
        for host, backend, filesystem in product(LINUX, ('luks1', 'luks', 'veracrypt'), filesystems):
            with self.subTest(host=host, backend=backend, filesystem=filesystem):
                recipe = linux_userspace_file_recipe(host, filesystem, backend)
                self.assertEqual(recipe['key'],
                                 f'{host}/V01/{backend}/{filesystem}/inner/file/login-user/cli/passphrase/aes/default')
                self.assertEqual(recipe['requires'], [key_for(host, 'B05')])
                self.assertEqual(recipe['parameters']['backend'], backend)
                self.assertEqual(recipe['parameters']['filesystem'], filesystem)
                self.assertEqual((recipe['artifact_kind'], recipe['privilege']), ('installed', 'login-user'))
                self.assertEqual(required_capabilities(recipe),
                                 {'host.linux-filesystem', 'fuse.device-access', 'kernel.module.fuse'})
                steps = [step['id'] for step in recipe['assertions']]
                self.assertEqual('created-luks-profile' in steps, backend != 'veracrypt')
                self.assertEqual([step for step in steps if step.endswith('-resources-released')],
                                 ['write-resources-released', 'append-resources-released', 'verify-resources-released'])
                keys.add(recipe['key'])
        self.assertEqual(len(keys), 108)

    def test_invalid_routes_do_not_create_recipes(self):
        for filesystem in ('apfs', 'ufs1', 'ufs2', 'hammer2', 'zfs', 'none'):
            with self.subTest(filesystem=filesystem), self.assertRaises(ValueError):
                linux_userspace_file_recipe('archlinux', filesystem, 'luks')
        for host, backend in (('freebsd', 'luks1'), ('archlinux', 'luks2'), ('archlinux', 'cryfs')):
            with self.subTest(host=host, backend=backend), self.assertRaises(ValueError):
                linux_userspace_file_recipe(host, 'btrfs', backend)
