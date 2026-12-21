import os
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd.netbsd_cgd_chain import (cgd_backing_unit, cgd_ext4_identity, cgd_hammer2_identity,
                                              cgd_partition_identity, cgd_source_chain, disklabel_mount_record,
                                              observe_mounted_cgd)
from lurker_lab.suites.netbsd.netbsd_storage_smoke import netbsd_chain_matches


class NetBSDCgdChainTests(unittest.TestCase):
    def test_query_needs_one_matching_cgd_and_one_native_vnode(self):
        self.assertEqual(cgd_backing_unit("cgd2: vnd1d aes-xts \n", "cgd2"), "vnd1")
        for value in ("cgd0: vnd1d aes-xts \n", "cgd2: dk1 aes-xts \n", "cgd2: not in use\n",
                      "cgd2: vnd1a aes-xts \n", "cgd2: vnd1d aes-cbc \n", "cgd2: vnd1d aes-xts \ncgd3: not in use\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cgd_backing_unit(value, "cgd2")

    def test_short_vnode_name_must_be_the_same_root_owned_block_device(self):
        disk = SimpleNamespace(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=os.makedev(14, 3))
        with patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.Path.lstat", autospec=True) as observe:
            observe.return_value = disk
            self.assertEqual(cgd_backing_unit("cgd2: vnd1 aes-xts \n", "cgd2"), "vnd1")
            self.assertEqual([str(call.args[0]) for call in observe.call_args_list], ["/dev/vnd1", "/dev/vnd1d"])
            for change in ({"st_uid": 1234}, {"st_mode": stat.S_IFLNK}, {"st_rdev": os.makedev(14, 0)}):
                observe.side_effect = [SimpleNamespace(**(vars(disk) | change)), disk]
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "alias"):
                    cgd_backing_unit("cgd2: vnd1 aes-xts \n", "cgd2")

    def test_chain_binds_kernel_vnode_observation_to_the_original_identity(self):
        vnode = {"unit": "vnd1", "source_device": 25, "source_inode": 100, "authority": "VNDIOCGET"}
        with patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.vnode_backing_identity", return_value=vnode) as probe:
            value = cgd_source_chain("cgd2: vnd1d aes-xts \n", "cgd2", {"device": 25, "inode": 100})
            self.assertEqual(value["path"], "/dev/cgd2d")
            self.assertEqual(value["backing"], vnode)
            probe.assert_called_once_with("vnd1")
            with self.assertRaisesRegex(ValueError, "different source"):
                cgd_source_chain("cgd2: vnd1d aes-xts \n", "cgd2", {"device": 26, "inode": 100})

    def test_mounted_chain_requires_matching_read_only_native_observations(self):
        mountpoint = "/work/mnt"
        block_device = os.makedev(20, 3)
        descriptor = {"mountpoint": mountpoint, "source": "/dev/cgd0d", "system": "NetBSD", "filesystem": "ffs",
                      "readonly": False, "fsid_authority": "descriptor", "root": {"device": block_device}}
        claim = {"mountpoint": mountpoint, "image": "/work/image", "lock": {"boot": "123"},
                 "source": {"device": 25, "inode": 100}, "profile": {"verification": "ffs"}}
        devices = {
            "cgd0d": SimpleNamespace(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=block_device),
            "rcgd0d": SimpleNamespace(st_mode=stat.S_IFCHR, st_uid=0, st_rdev=os.makedev(81, 3)),
        }
        outputs = {
            ("/sbin/mount",): "/dev/dk1 on / type ffs (local)\n/dev/cgd0d on /work/mnt type ffs (local, log)\n",
            ("/sbin/cgdconfig", "-lv", "cgd0"): "cgd0: vnd1d aes-xts \n",
            ("/usr/sbin/dumpfs", "-s", "/dev/rcgd0d"): (
                "file system: /dev/rcgd0d\nformat\tFFSv2\n"
                "magic\t19540119\ttime\tThu Mar 10 15:00:00 2022\n"
                "superblock location\t65536\tid\t[ 1234 5678 ]\n"),
        }

        def query(argv):
            return {"stdout": outputs[tuple(argv)], "exit": 0, "stderr": ""}

        with (patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.root_path", side_effect=lambda path: path),
              patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.Path.lstat", autospec=True, side_effect=lambda path: devices[path.name]),
              patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.vnode_backing_identity",
                    return_value={"unit": "vnd1", "source_device": 25, "source_inode": 100})):
            value = observe_mounted_cgd(claim, descriptor, query)
            self.assertEqual(value["ffs"]["filesystem_id"], "1234:5678")
            self.assertTrue(value["wapbl"])
            with self.assertRaisesRegex(ValueError, "FFSv1"):
                observe_mounted_cgd(claim, descriptor, query, filesystem="ufs1")
            dump = ("/usr/sbin/dumpfs", "-s", "/dev/rcgd0d")
            outputs[dump] = outputs[dump].replace("FFSv2", "FFSv1").replace("19540119", "11954").replace("65536", "8192")
            first = observe_mounted_cgd(claim, descriptor, query, filesystem="ufs1")
            self.assertEqual(first["ffs"], {"filesystem": "ufs1", "filesystem_id": "1234:5678", "superblock_offset": 8192})
            self.assertTrue(first["wapbl"])
            devices["rcgd0d"].st_rdev = os.makedev(81, 4)
            with self.assertRaisesRegex(ValueError, "device nodes"):
                observe_mounted_cgd(claim, descriptor, query, filesystem="ufs1")

    def test_ntfs_chain_requires_the_exact_perfuse_mount_and_native_data_partition(self):
        mountpoint = "/work/mnt"
        descriptor = {"mountpoint": mountpoint, "source": "/dev/cgd0a", "system": "NetBSD",
                      "filesystem": "puffs|perfuse|fuseblk", "readonly": False, "fsid_authority": "descriptor",
                      "root": {"device": 96764}}
        claim = {"mountpoint": mountpoint, "image": "/work/image", "lock": {"boot": "123"},
                 "source": {"device": 25, "inode": 100, "bytes": 512 * 1024**2}, "profile": {"verification": "disklabel"}}
        devices = {
            "cgd0a": SimpleNamespace(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=os.makedev(20, 0)),
            "rcgd0a": SimpleNamespace(st_mode=stat.S_IFCHR, st_uid=0, st_rdev=os.makedev(81, 0)),
        }
        outputs = {
            ("/sbin/mount",): "/dev/dk1 on / type ffs (local)\n/dev/cgd0a on /work/mnt type puffs|perfuse|fuseblk (local)\n",
            ("/sbin/cgdconfig", "-lv", "cgd0"): "cgd0: vnd1d aes-xts \n",
            ("/usr/sbin/fstyp", "-u", "/dev/rcgd0a"): "ntfs\n",
            ("/sbin/disklabel", "/dev/rcgd0d"): (
                "# /dev/rcgd0d:\nbytes/sector: 512\ntotal sectors: 1048576\n"
                " a: 1046528 2048 NTFS\n d: 1048576 0 unused\n"),
        }

        def query(argv):
            return {"stdout": outputs[tuple(argv)], "exit": 0, "stderr": ""}

        facts = {"raw_partition": "/dev/rcgd0a", "type": "ntfs", "filesystem_id": "1234567890abcdef"}
        with (patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.cgd_partition_identity", return_value=facts) as read,
              patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.root_path", side_effect=lambda path: path),
              patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.Path.lstat", autospec=True, side_effect=lambda path: devices[path.name]),
              patch("lurker_lab.suites.netbsd.netbsd_cgd_chain.vnode_backing_identity",
                    return_value={"unit": "vnd1", "source_device": 25, "source_inode": 100})):
            value = observe_mounted_cgd(claim, descriptor, query, filesystem="ntfs")
            self.assertEqual(value["ntfs"], facts | {'slice_bytes': 511 * 1024**2})
            read.assert_called_once_with('/dev/rcgd0a', devices['rcgd0a'], 512 * 1024**2, 'ntfs')
            self.assertEqual(value["cgd"]["path"], "/dev/cgd0d")
            with self.assertRaisesRegex(ValueError, "native CGD"):
                observe_mounted_cgd(claim, descriptor | {"source": "/dev/cgd0d"}, query, filesystem="ntfs")
            with self.assertRaisesRegex(ValueError, "writable NTFS"):
                observe_mounted_cgd(claim, descriptor | {"filesystem": "puffs|cryfs@/work"}, query, filesystem="ntfs")
            outputs[("/usr/sbin/fstyp", "-u", "/dev/rcgd0a")] = "ext2fs\n"
            with self.assertRaisesRegex(ValueError, "partition is not NTFS"):
                observe_mounted_cgd(claim, descriptor, query, filesystem="ntfs")
            outputs[('/sbin/mount',)] = outputs[('/sbin/mount',)].replace('puffs|perfuse|fuseblk', 'msdos')
            outputs[('/usr/sbin/fstyp', '-u', '/dev/rcgd0a')] = 'msdosfs\n'
            fat = descriptor | {'filesystem': 'msdos', 'root': {'device': devices['cgd0a'].st_rdev}}
            read.return_value = {'filesystem_id': '12345678', 'type': 'fat32'}
            disklabel = ('/sbin/disklabel', '/dev/rcgd0d')
            with self.assertRaisesRegex(ValueError, 'disklabel slice'):
                observe_mounted_cgd(claim, fat, query, filesystem='fat32')
            outputs[disklabel] = outputs[disklabel].replace('NTFS', 'MSDOS')
            observed = observe_mounted_cgd(claim, fat, query, filesystem='fat32')
            self.assertEqual(observed['fat32'], read.return_value | {'slice_bytes': 511 * 1024**2})
            read.assert_called_with('/dev/rcgd0a', devices['rcgd0a'], 512 * 1024**2, 'fat32')
            with self.assertRaisesRegex(ValueError, 'device nodes'):
                observe_mounted_cgd(claim, fat | {'root': {'device': 0}}, query, filesystem='fat32')

    def test_ntfs_boot_sector_belongs_to_the_original_raw_slice(self):
        import struct

        raw = '/dev/rcgd0a'
        node = SimpleNamespace(st_mode=stat.S_IFCHR, st_uid=0, st_rdev=os.makedev(81, 0), st_dev=9, st_ino=18)
        image_bytes = 512 * 1024**2
        sector = bytearray(512)
        sector[3:11] = b'NTFS    '
        sector[510:512] = b'\x55\xaa'
        struct.pack_into('<HB', sector, 11, 512, 8)
        struct.pack_into('<QQQ', sector, 0x28, image_bytes // 512 - 2048 - 1, 4, 100)
        struct.pack_into('<Q', sector, 0x48, 0x1234567890abcdef)
        with (patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.open', return_value=73),
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.close') as close,
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.fstat', return_value=node),
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.pread', return_value=bytes(sector)) as read,
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.Path.lstat', return_value=node) as current):
            result = cgd_partition_identity(raw, node, image_bytes, 'ntfs')
            self.assertEqual(result['filesystem_id'], '1234567890abcdef')
            self.assertEqual(result['raw_partition'], raw)
            self.assertEqual(result['slice_bytes'], image_bytes - 2048 * 512)
            self.assertTrue(result['within_slice'])
            read.assert_called_once_with(73, 512, 0)
            close.assert_called_once_with(73)
            struct.pack_into('<Q', sector, 40, image_bytes // 512 - 1)
            read.return_value = bytes(sector)
            oversized = cgd_partition_identity(raw, node, image_bytes, 'ntfs')
            self.assertEqual(oversized['filesystem_id'], result['filesystem_id'])
            self.assertEqual(oversized['filesystem_bytes'], image_bytes - 512)
            self.assertFalse(oversized['within_slice'])
            current.return_value = SimpleNamespace(**(vars(node) | {'st_ino': 99}))
            with self.assertRaisesRegex(ValueError, 'changed during'):
                cgd_partition_identity(raw, node, image_bytes, 'ntfs')

    def test_hammer2_requires_its_aligned_signature_bounded_slice_and_data_identifiers(self):
        image_bytes = 1032 * 1024**2
        boot = bytes.fromhex('11201705324d4148') + bytes(504)
        label = ('# /dev/rcgd0d:\nbytes/sector: 512\ntotal sectors: 2113536\n'
                 ' a:   2111488      2048    unknown    # comment\n'
                 ' d:   2113536         0     unused\n')
        fsid = '60ad1d0c-bda5-4f66-85a8-650506737544'
        cluster = '16090bab-3419-46e8-9334-570c56efa04f'
        tool = '/usr/pkg/sbin/hammer2'
        responses = {('/sbin/disklabel', '/dev/rcgd0d'): label,
                     (tool, '-s', '/work/mnt', 'pfs-fsid', 'DATA'): fsid + '\n',
                     (tool, '-s', '/work/mnt', 'pfs-clid', 'DATA'): cluster + '\n'}

        def output(argv):
            return responses[tuple(argv)]

        result = cgd_hammer2_identity(boot, '/dev/rcgd0a', image_bytes, '/work/mnt', output)
        self.assertEqual(result, {'filesystem': 'hammer2', 'filesystem_id': fsid, 'cluster_uuid': cluster,
                                  'slice_bytes': image_bytes - 1024**2})
        with self.assertRaisesRegex(ValueError, 'volume signature'):
            cgd_hammer2_identity(boot[:8], '/dev/rcgd0a', image_bytes, '/work/mnt', output)
        responses[('/sbin/disklabel', '/dev/rcgd0d')] = label.replace('2111488', '2113536')
        with self.assertRaisesRegex(ValueError, 'disklabel slice'):
            cgd_hammer2_identity(boot, '/dev/rcgd0a', image_bytes, '/work/mnt', output)
        responses[('/sbin/disklabel', '/dev/rcgd0d')] = label
        responses[(tool, '-s', '/work/mnt', 'pfs-clid', 'DATA')] = '00000000-0000-0000-0000-000000000000\n'
        with self.assertRaisesRegex(ValueError, 'cluster UUID'):
            cgd_hammer2_identity(boot, '/dev/rcgd0a', image_bytes, '/work/mnt', output)

    def test_ext4_checks_restricted_features_and_preserves_an_oversized_volume_for_close(self):
        provider_bytes = 512 * 1024**2
        slice_bytes = provider_bytes - 1024**2
        label = ('# /dev/rcgd0d:\nbytes/sector: 512\ntotal sectors: 1048576\n'
                 ' a: 1046528 2048 Linux Ext2\n d: 1048576 0 unused\n')
        sector = bytearray(1024)
        struct.pack_into('<I', sector, 0x04, slice_bytes // 4096)
        struct.pack_into('<I', sector, 0x18, 2)
        sector[0x38:0x3a] = b'\x53\xef'
        struct.pack_into('<II', sector, 0x5c, 4, 0x40)
        sector[0x68:0x78] = bytes.fromhex('f9aab4607c2943e8bfacdb9c3428b9f7')

        def observe():
            return cgd_ext4_identity(bytes(sector), '/dev/rcgd0a', provider_bytes, lambda argv: label)

        fitted = observe()
        self.assertTrue(fitted['within_slice'])
        self.assertEqual((fitted['slice_bytes'], fitted['filesystem_bytes']), (slice_bytes, slice_bytes))
        struct.pack_into('<I', sector, 0x04, provider_bytes // 4096)
        self.assertFalse(observe()['within_slice'])
        struct.pack_into('<I', sector, 0x64, 0x400)
        with self.assertRaisesRegex(ValueError, 'native writable feature profile'):
            observe()

    def test_ext4_mount_identity_distinguishes_other_puffs_mounts(self):
        mount = {'source': '/dev/puffs', 'type': 'puffs|/dev/cgd0a', 'target': '/work/mnt', 'flags': ['local']}
        other = mount | {'type': 'puffs|/dev/vnd0d', 'target': '/work/other'}
        descriptor = {'system': 'NetBSD', 'source': '/dev/puffs', 'mountpoint': '/work/mnt',
                      'filesystem': 'puffs|/dev/cgd0a', 'fsid_authority': 'descriptor', 'readonly': False}
        self.assertEqual(disklabel_mount_record([other, mount], descriptor, 'ext4', 'cgd0'), mount)
        with self.assertRaisesRegex(ValueError, 'one writable EXT4 partition'):
            disklabel_mount_record([other, mount, mount | {'target': '/work/duplicate'}], descriptor, 'ext4', 'cgd0')

    def test_exfat_extent_must_fit_the_disklabel_even_if_it_fits_the_whole_provider(self):
        raw = '/dev/rcgd0a'
        node = SimpleNamespace(st_mode=stat.S_IFCHR, st_uid=0, st_rdev=os.makedev(81, 0), st_dev=9, st_ino=18)
        image_bytes = 512 * 1024**2
        slice_bytes = image_bytes - 1024**2
        sectors = slice_bytes // 512
        label = ('# /dev/rcgd0d:\nbytes/sector: 512\ntotal sectors: 1048576\n'
                 ' a: 1046528 2048 unknown\n d: 1048576 0 unused\n')
        packet = bytearray(512)
        packet[:11] = b'\xeb\x76\x90EXFAT   '
        packet[510:] = b'\x55\xaa'
        struct.pack_into('<QQ6I', packet, 64, 0, sectors, 24, 256, 512, (sectors - 512) // 64, 2, 0x02468ace)
        struct.pack_into('<H', packet, 104, 0x100)
        packet[108:111] = bytes((9, 6, 1))

        with (patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.open', return_value=73),
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.close'),
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.fstat', return_value=node),
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.os.pread', return_value=bytes(packet)) as read,
              patch('lurker_lab.suites.netbsd.netbsd_cgd_chain.Path.lstat', return_value=node)):
            facts = cgd_partition_identity(raw, node, image_bytes, 'exfat', output=lambda argv: label)
            self.assertTrue(facts['within_slice'])
            self.assertEqual((facts['filesystem_id'], facts['slice_bytes']), ('02468ace', slice_bytes))
            read.assert_called_once_with(73, 512, 0)
            struct.pack_into('<Q', packet, 72, image_bytes // 512)
            read.return_value = bytes(packet)
            oversized = cgd_partition_identity(raw, node, image_bytes, 'exfat', output=lambda argv: label)
            self.assertFalse(oversized['within_slice'])
            self.assertEqual(oversized['filesystem_id'], facts['filesystem_id'])

    def test_native_mount_identity_does_not_pass_the_extent_check(self):
        claim = {'image': '/work/image', 'mountpoint': '/work/mnt', 'filesystem': 'ntfs',
                 'source': {'uid': 9, 'gid': 9, 'device': 10, 'inode': 11, 'bytes': 512 * 1024**2},
                 'profile': {'sidecar': {'uid': 9, 'gid': 9, 'device': 10, 'inode': 12}}}
        cgd = {'path': '/dev/cgd0d', 'unit': 'cgd0', 'cipher': 'aes-xts',
               'backing': {'authority': 'VNDIOCGET', 'source_device': 10, 'source_inode': 11}}
        mount = {'mountpoint': '/work/mnt', 'fsid_authority': 'descriptor', 'readonly': False,
                 'source': '/dev/cgd0a', 'filesystem': 'puffs|perfuse|fuseblk'}
        facts = {'filesystem': 'ntfs', 'type': 'ntfs', 'filesystem_id': '1234567890abcdef',
                 'slice_bytes': 511 * 1024**2, 'filesystem_bytes': 511 * 1024**2 - 512,
                 'raw_partition': '/dev/rcgd0a', 'within_slice': True}
        chain = claim | {'system': 'NetBSD', 'boot': 'original', 'cgd': cgd, 'mount': mount, 'ntfs': facts}
        with patch('lurker_lab.suites.netbsd.netbsd_storage_smoke.netbsd_backend_matches', return_value=True):
            self.assertTrue(netbsd_chain_matches(chain, claim, 'original'))
            for change in ({'within_slice': False}, {'slice_bytes': 512 * 1024**2}, {'filesystem_bytes': 512 * 1024**2}):
                with self.subTest(change=change):
                    self.assertFalse(netbsd_chain_matches(chain | {'ntfs': facts | change}, claim, 'original'))

    def test_zfs_caller_proof_requires_both_guids_and_the_original_slice(self):
        pool = 'lurker_42-1234-0'
        capacity = 512 * 1024**2
        claim = {'image': '/work/image', 'mountpoint': '/work/mnt', 'filesystem': 'zfs',
                 'source': {'uid': 9, 'gid': 9, 'device': 10, 'inode': 11, 'bytes': capacity},
                 'profile': {'sidecar': {'uid': 9, 'gid': 9, 'device': 10, 'inode': 12}}}
        cgd = {'path': '/dev/cgd0d', 'unit': 'cgd0', 'cipher': 'aes-xts',
               'backing': {'authority': 'VNDIOCGET', 'source_device': 10, 'source_inode': 11}}
        mount = {'mountpoint': '/work/mnt', 'fsid_authority': 'descriptor', 'readonly': False,
                 'source': pool, 'filesystem': 'zfs'}
        facts = {'filesystem': 'zfs', 'type': 'zfs', 'pool': pool, 'pool_guid': '123', 'dataset_guid': '456',
                 'filesystem_id': '000000000000007b00000000000001c8', 'raw_partition': '/dev/rcgd0a',
                 'slice_bytes': capacity - 1024**2, 'filesystem_bytes': 504 * 1024**2, 'within_slice': True}
        chain = claim | {'system': 'NetBSD', 'boot': 'original', 'cgd': cgd, 'mount': mount, 'zfs': facts}
        with patch('lurker_lab.suites.netbsd.netbsd_storage_smoke.netbsd_backend_matches', return_value=True):
            self.assertTrue(netbsd_chain_matches(chain, claim, 'original'))
            for modified in ({'pool_guid': '321'}, {'dataset_guid': '654'}, {'filesystem_bytes': capacity},
                             {'raw_partition': '/dev/rcgd1a'}, {'pool': 'lurker_43-1234-0'}):
                with self.subTest(modified=modified):
                    self.assertFalse(netbsd_chain_matches(chain | {'zfs': facts | modified}, claim, 'original'))
