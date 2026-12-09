from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux_ufs_module import read_ufs_formatter, read_ufs_module


class LinuxUfsModuleTests(unittest.TestCase):
    def setUp(self):
        self.identity = SimpleNamespace(system="Linux", release="7.3.0-test", boot="assigned-boot")
        self.source = {
            "name": "ufs",
            "filename": "/lib/modules/7.3.0-test/kernel/fs/ufs/ufs.ko",
            "sha256": "a" * 64,
            "vermagic": "7.3.0-test SMP",
            "srcversion": "DEADBEEF",
            "loaded": False,
        }
        module = patch("lurker_lab.suites.linux_ufs_module.module")
        system = patch("lurker_lab.suites.linux_ufs_module.platform.system", return_value="Linux")
        release = patch("lurker_lab.suites.linux_ufs_module.platform.release", return_value=self.identity.release)
        for context in (module, system, release):
            self.addCleanup(context.stop)
        self.module = module.start()
        system.start()
        release.start()
        self.module.return_value = {"status": "ready", "observed": self.source}

    def test_selected_module_evidence_without_loading(self):
        result = read_ufs_module(self.identity)
        self.assertTrue(result["ready"])
        self.assertFalse(result["loaded_source_matches"])
        self.assertEqual(result["boot"], "assigned-boot")
        self.assertEqual(result["module"]["sha256"], "a" * 64)
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])

    def test_loaded_module_requires_matching_source(self):
        self.source["loaded"] = True
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])
        self.source["loaded_srcversion"] = "ABC"
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])
        self.source["loaded_srcversion"] = self.source["srcversion"]
        self.assertTrue(read_ufs_module(self.identity, require_loaded=True)["ready"])
        self.module.return_value["status"] = "blocked"
        self.assertFalse(read_ufs_module(self.identity, require_loaded=True)["ready"])

    def test_builtin_inventory_does_not_supply_a_module_digest(self):
        self.module.return_value["observed"] = {
            "loaded": True, "filename": "(builtin)", "builtin_inventory_sha256": "b" * 64,
        }
        self.assertFalse(read_ufs_module(self.identity)["ready"])

    def test_rejects_another_kernel_before_observing_the_module(self):
        self.identity.release = "7.3.0-other"
        with self.assertRaisesRegex(ValueError, "running Linux kernel"):
            read_ufs_module(self.identity)
        self.module.assert_not_called()

    def test_missing_or_untrusted_ufs_formatter_stays_blocked(self):
        namespace = "lurker_lab.suites.linux_ufs_module"
        with patch(namespace + ".shutil.which") as which, patch(namespace + ".trusted_path") as trusted:
            which.return_value = None
            result = read_ufs_formatter({"PATH": "/usr/local/bin:/usr/bin"})
            self.assertFalse(result["ready"])
            which.assert_called_once_with("makefs-freebsd", path="/usr/local/bin:/usr/bin")
            which.return_value = "/site/bin/makefs-freebsd"
            trusted.side_effect = ValueError("unsafe administrator-owned path")
            self.assertEqual(read_ufs_formatter({}), {"ready": False, "problem": "unsafe administrator-owned path"})
