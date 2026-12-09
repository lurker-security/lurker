import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd_cgd_chain import cgd_backing_unit, cgd_source_chain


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
