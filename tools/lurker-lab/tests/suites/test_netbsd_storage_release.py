from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd.netbsd_storage_release import netbsd_storage_released


class NetBSDStorageReleaseTests(unittest.TestCase):
    def test_original_device_units_and_source_references_must_be_absent(self):
        claim = {"source": {"device": 55, "inode": 10}, "source_parent": "/fixture/source",
                 "mountpoint": "/fixture/mnt", "image": "/fixture/source/image"}
        chain = {"cgd": {"unit": "cgd0", "backing": {"unit": "vnd0"}}}
        outputs = {"cgd0": "cgd0: not in use\n", "vnd0": "vnd0: not in use\n",
                   "vnd1": "vnd1: / (/dev/dk1) inode 44\n"}

        def query(argv):
            return {"exit": 0, "stdout": outputs[argv[-1]], "stderr": ""}

        prefix = "lurker_lab.suites.netbsd.netbsd_storage_release."
        with (patch(prefix + "root_path") as root,
              patch("os.lstat", return_value=SimpleNamespace(st_gid=2)),
              patch("grp.getgrgid", return_value=SimpleNamespace(gr_name="kmem")) as group,
              patch(prefix + "device_units", return_value=["vnd0", "vnd1"]),
              patch(prefix + "vnode_backing_identity", return_value={"source_device": 55, "source_inode": 44}) as vnode,
              patch(prefix + "bsd_active_references", return_value={"processes": [], "observed_processes": 8}) as processes):
            result = netbsd_storage_released(claim, chain, query)
            self.assertEqual(result["kernel_vnodes"], 0)
            root.assert_any_call("/usr/bin/fstat", file_gid=2)
            root.assert_any_call("/usr/bin/pmap", file_gid=2)
            self.assertIn(claim["image"] + ".cgdparams", processes.call_args.args[0])
            vnode.return_value["source_inode"] = 10
            with self.assertRaisesRegex(ValueError, "still references"):
                netbsd_storage_released(claim, chain, query)
            vnode.return_value["source_inode"] = 44
            outputs["cgd0"] = "cgd0: vnd0d \n"
            with self.assertRaisesRegex(ValueError, "remains configured"):
                netbsd_storage_released(claim, chain, query)
            outputs["cgd0"] = "cgd0: not in use\n"
            processes.return_value["processes"] = [555]
            with self.assertRaisesRegex(ValueError, "processes still reference"):
                netbsd_storage_released(claim, chain, query)
            group.return_value.gr_name = "users"
            with self.assertRaisesRegex(ValueError, "native kmem group"):
                netbsd_storage_released(claim, chain, query)
