from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment import linux_drivers as drivers


def ufs(filename, loaded=False):
    config = {"options": {"CONFIG_UFS_FS_WRITE": "n"}}
    return {"id": "kernel.module.ufs", "status": "ready", "observed": {
        "filename": filename, "loaded": loaded, "boot_configuration": config}}


class DriverTests(unittest.TestCase):
    def test_leap_kernel_compiler_only_applies_to_matching_module_build(self):
        identity = SimpleNamespace(host_id="opensuse", release="7.3.8")
        env = {"PATH": "/usr/bin"}
        with tempfile.TemporaryDirectory() as tmp, patch.object(drivers, "trusted_path"), \
             patch.object(Path, "read_text", return_value="CONFIG_GCC_VERSION=130500") as read:
            selected = drivers.compiler_environment(identity, env, Path(tmp))
            self.assertEqual(selected["PATH"], tmp + ":/usr/bin")
            self.assertEqual((Path(tmp) / "gcc").readlink(), Path("/usr/bin/gcc-13"))
            read.return_value = "CONFIG_GCC_VERSION=150300"
            self.assertEqual(drivers.compiler_environment(identity, env, Path(tmp)), {"PATH": "/usr/bin"})

    def test_read_only_stock_ufs_needs_build_but_site_module_can_differ(self):
        stock = ufs("/lib/modules/7.3/kernel/fs/ufs/ufs.ko.xz")
        self.assertEqual(drivers.requirements(stock, "ufs"), (True, []))
        self.assertEqual(stock["status"], "blocked")
        local = ufs("/lib/modules/7.3/updates/lurker/ufs.ko")
        self.assertEqual(drivers.requirements(local, "ufs"), (False, []))
        self.assertEqual(local["status"], "ready")

    def test_leave_active_and_builtin_drivers_alone(self):
        for row in (ufs("/lib/modules/7.3/kernel/fs/ufs/ufs.ko", True), ufs("(builtin)")):
            self.assertEqual(drivers.requirements(row, "ufs"), (False, []))
            self.assertEqual(row["status"], "blocked")

    def test_native_module_can_lack_just_the_formatter(self):
        row = {"status": "ready", "observed": {"loaded": True}}
        with patch.object(drivers.shutil, "which", return_value=None):
            self.assertEqual(drivers.requirements(row, "apfs"), (False, ["mkapfs"]))
        self.assertEqual(row["status"], "blocked")

    def test_missing_checkout_or_headers_never_installs(self):
        with patch.object(drivers, "install") as install:
            for source, status in ((None, "ready"), ("/checkout", "blocked")):
                rows = [{"id": "kernel.matching-headers", "status": status},
                        {"id": "kernel.module.ntfs3", "status": "blocked", "observed": {"loaded": False}}]
                changes, _ = drivers.prepare(None, None, {}, source, {}, {}, None, rows)
                self.assertFalse(changes)
            install.assert_not_called()

    def test_refresh_observations_after_installing_missing_driver(self):
        rows = [{"id": "kernel.matching-headers", "status": "ready"}, ufs("/kernel/fs/ufs/ufs.ko")]
        after = [rows[0], ufs("/updates/lurker/ufs.ko")]
        with patch.object(drivers, "install", side_effect=lambda *args: args[-1].append("ufs")), \
             patch.object(drivers.linux_kernel, "probe", return_value=after):
            changes, result = drivers.prepare(None, None, {}, "/checkout", {}, {"token": "a"}, None, rows)
            self.assertEqual(changes, ["ufs"])
            self.assertEqual(result[1]["status"], "ready")

    def test_preserve_preexisting_utility(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(drivers, "trusted_path"), \
             patch.object(drivers.subprocess, "run") as run:
            target = Path(tmp) / "zpool"
            target.write_text("native")
            source = Path(tmp) / "candidate"
            source.write_text("candidate")
            with self.assertRaisesRegex(ValueError, "Preserve existing"):
                drivers.publish(None, "token", source, target, [])
            self.assertEqual(target.read_text(), "native")
            run.assert_not_called()
