import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd_cgd_chain import cgd_backing_unit, cgd_source_chain, observe_mounted_cgd


class NetBSDCgdChainTests(unittest.TestCase):
    def test_query_needs_one_matching_cgd_and_one_native_vnode(self):
        self.assertEqual(cgd_backing_unit("cgd2: vnd1d aes-xts \n", "cgd2"), "vnd1")
        for value in ("cgd0: vnd1d aes-xts \n", "cgd2: dk1 aes-xts \n", "cgd2: not in use\n",
                      "cgd2: vnd1d aes-cbc \n", "cgd2: vnd1d aes-xts \ncgd3: not in use\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cgd_backing_unit(value, "cgd2")

    def test_chain_binds_kernel_vnode_observation_to_the_original_identity(self):
        vnode = {"unit": "vnd1", "source_device": 25, "source_inode": 100, "authority": "VNDIOCGET"}
        with patch("lurker_lab.suites.netbsd_cgd_chain.vnode_backing_identity", return_value=vnode) as probe:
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

        with (patch("lurker_lab.suites.netbsd_cgd_chain.root_path", side_effect=lambda path: path),
              patch("lurker_lab.suites.netbsd_cgd_chain.Path.lstat", autospec=True, side_effect=lambda path: devices[path.name]),
              patch("lurker_lab.suites.netbsd_cgd_chain.vnode_backing_identity",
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
                 "source": {"device": 25, "inode": 100}, "profile": {"verification": "disklabel"}}
        devices = {
            "cgd0a": SimpleNamespace(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=os.makedev(20, 0)),
            "rcgd0a": SimpleNamespace(st_mode=stat.S_IFCHR, st_uid=0, st_rdev=os.makedev(81, 0)),
        }
        outputs = {
            ("/sbin/mount",): "/dev/dk1 on / type ffs (local)\n/dev/cgd0a on /work/mnt type puffs|perfuse|fuseblk (local)\n",
            ("/sbin/cgdconfig", "-lv", "cgd0"): "cgd0: vnd1d aes-xts \n",
            ("/usr/sbin/fstyp", "-u", "/dev/rcgd0a"): "ntfs\n",
        }

        def query(argv):
            return {"stdout": outputs[tuple(argv)], "exit": 0, "stderr": ""}

        with (patch("lurker_lab.suites.netbsd_cgd_chain.root_path", side_effect=lambda path: path),
              patch("lurker_lab.suites.netbsd_cgd_chain.Path.lstat", autospec=True, side_effect=lambda path: devices[path.name]),
              patch("lurker_lab.suites.netbsd_cgd_chain.vnode_backing_identity",
                    return_value={"unit": "vnd1", "source_device": 25, "source_inode": 100})):
            value = observe_mounted_cgd(claim, descriptor, query, filesystem="ntfs")
            self.assertEqual(value["ntfs"], {"raw_partition": "/dev/rcgd0a", "type": "ntfs"})
            self.assertEqual(value["cgd"]["path"], "/dev/cgd0d")
            with self.assertRaisesRegex(ValueError, "native CGD"):
                observe_mounted_cgd(claim, descriptor | {"source": "/dev/cgd0d"}, query, filesystem="ntfs")
            with self.assertRaisesRegex(ValueError, "writable NTFS"):
                observe_mounted_cgd(claim, descriptor | {"filesystem": "puffs|cryfs@/work"}, query, filesystem="ntfs")
            outputs[("/usr/sbin/fstyp", "-u", "/dev/rcgd0a")] = "ext2fs\n"
            with self.assertRaisesRegex(ValueError, "partition is not NTFS"):
                observe_mounted_cgd(claim, descriptor, query, filesystem="ntfs")
