from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.checks.filesystem_probes import UFS2_SOURCE
from lurker_lab.suites.planning import host_capabilities as probes


class HostCapabilityTests(unittest.TestCase):
    def observe(self, system, names):
        return probes.native_capabilities(SimpleNamespace(tools={"python": "/bin/python"}),
                                          SimpleNamespace(system=system), {"token": "test"}, {}, None, set(names))

    def test_kernel_check_only_reads_the_selected_runtime_modules(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        identity = SimpleNamespace(system="Linux", release="test")
        with patch.object(probes.linux_kernel, "headers", side_effect=AssertionError("build headers")), \
             patch.object(probes.linux_kernel, "module", return_value={"id": "kernel.module.fuse"}) as module:
            rows = probes.native_capabilities(None, identity, None, {}, root, {"kernel.module.fuse"})
        self.assertIn({"id": "kernel.module.fuse"}, rows)
        self.assertEqual([call.args[:2] for call in module.call_args_list], [("fuse", "test")])

    def test_missing_helper_does_not_discard_other_capabilities(self):
        with patch.object(probes, "trusted_path", side_effect=FileNotFoundError("helper")), \
             patch.object(probes.linux_kernel, "probe", return_value=[{"id": "kernel.module.fuse", "status": "ready"}]), \
             patch.object(probes, "observe_installation", side_effect=AssertionError("unselected UFS2")), \
             patch.object(probes.cms_probe, "probe", side_effect=AssertionError("unselected CMS")):
            results = self.observe("Linux", ["host.linux-filesystem", "kernel.module.fuse"])
        statuses = {row["id"]: row["status"] for row in results}
        self.assertEqual(statuses["host.linux-filesystem"], "blocked")
        self.assertEqual(statuses["kernel.module.fuse"], "ready")

    def test_linux_helper_uses_the_first_trusted_executable_in_product_order(self):
        self.assertEqual(probes.LINUX_FILESYSTEM_HELPERS, (
            "/usr/lib/lurker/libexec/lurker/filesystems/lurker-fs",
            "/usr/local/libexec/lurker-fs", "/usr/local/bin/lurker-fs",
            "/usr/libexec/lurker-fs", "/usr/bin/lurker-fs"))
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        paths = [root / str(i) for i in range(4)]
        self.enterContext(patch.object(probes, "LINUX_FILESYSTEM_HELPERS", paths))
        for path in paths[1:]:
            path.write_bytes(b"test helper")
            path.chmod(0o755)
        paths[1].chmod(0o644)
        paths[3].rename(root / "real")
        paths[3].symlink_to(root / "real")
        with patch.object(probes, "trusted_path", side_effect=[ValueError("unsafe"), None]) as trust, \
             patch("lurker_lab.common.checks.filesystem_probes.linux_marker",
                   return_value={"exit": 0, "marker": "lurker-userspace-5"}) as marker:
            result = probes.filesystem_helper("Linux", {})
        self.assertEqual([call.args[0] for call in trust.call_args_list], [paths[2], root / "real"])
        marker.assert_called_once_with(str(root / "real"), {})
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["observed"]["path"], str(root / "real"))

    def test_wrong_linux_helper_protocol_cannot_fall_through_to_another_executable(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        paths = [root / name for name in ("first", "second")]
        for path in paths:
            path.touch(mode=0o755)
        with patch.object(probes, "LINUX_FILESYSTEM_HELPERS", paths), patch.object(probes, "trusted_path"), \
             patch("lurker_lab.common.checks.filesystem_probes.linux_marker",
                   return_value={"exit": 0, "marker": "lurker-userspace-4"}) as marker:
            result = probes.filesystem_helper("Linux", {})
        marker.assert_called_once_with(str(paths[0]), {})
        self.assertEqual(result["status"], "blocked")

    def test_cms_version_and_capabilities_are_both_required(self):
        names = ["file.cms-shared", "file.cms-mlkem-768", "file.cms-mlkem-1024"]
        for version, expected in [
            (None, ["blocked", "blocked", "blocked"]),
            ("invalid", ["blocked", "blocked", "blocked"]),
            ("2.9.9", ["blocked", "blocked", "blocked"]),
            ("3.0.0", ["ready", "blocked", "blocked"]),
            ("3.5.10", ["ready", "blocked", "blocked"]),
            ("3.6.0", ["ready", "ready", "blocked"]),
            ("3.10.2", ["ready", "ready", "blocked"]),
            ("4.0.4", ["ready", "ready", "blocked"]),
        ]:
            library = {"version": version} if version else None
            measured = [probes.capability(names[0], {}, {"library": library}, bool(library)),
                        probes.capability(names[1], {}, {"round_trip": True}, True),
                        probes.capability(names[2], {}, {"round_trip": False}, False)]
            with self.subTest(version=version), patch.object(probes.cms_probe, "probe", return_value=measured):
                rows = self.observe("OpenBSD", names)
                self.assertEqual([row["status"] for row in rows], expected)
                self.assertEqual([row["expected"]["minimum_openssl"] for row in rows], ["3.0", "3.6", "3.6"])
                self.assertEqual(rows[1]["observed"]["openssl_version"], version or "")

    def test_patched_driver_must_match_both_reviewed_patches(self):
        driver = {"path": "/usr/local/bin/fuse-ufs", "manifest": "/protected/manifest.json", "sha256": "a" * 64}
        with patch.object(probes, "observe_installation", return_value=driver), \
             patch.object(probes, "read_json", return_value={"upstream": UFS2_SOURCE, "binary_sha256": driver["sha256"]}), \
             patch.object(probes, "sha256_file", return_value="unexpected"), patch.object(probes.subprocess, "run") as run:
            self.assertEqual(probes.corrected_driver({})["status"], "blocked")
            run.assert_not_called()

    def test_mac_checks_the_current_python_without_requesting_new_approvals(self):
        with patch("lurker_lab.common.macos.capabilities", return_value=[]) as check:
            self.observe("Darwin", ["macos.xcode-tools"])
            self.assertEqual(check.call_args.args[1], "/bin/python")

    def test_mac_checks_the_installed_signer_only_for_guardian_cases(self):
        helper = "macos.macfuse-installation"
        runtime = "macos.macfuse3-runtime"
        installed = probes.capability(helper, {}, {}, True)
        with patch("lurker_lab.common.macos.capabilities", return_value=[installed]), \
             patch("lurker_lab.common.macos_fuse._verify_macfuse3", return_value=3) as verify, \
             patch("lurker_lab.common.macos_fuse.macfuse_sdk_package", side_effect=AssertionError("build SDK")):
            self.assertEqual(self.observe("Darwin", [helper]), [installed])
            verify.assert_not_called()
            rows = self.observe("Darwin", [helper, runtime])
        verify.assert_called_once_with()
        self.assertEqual({row["id"]: row["status"] for row in rows}, {helper: "ready", runtime: "blocked"})

    def test_openbsd_only_inspects_under_the_active_lock(self):
        with patch("lurker_lab.common.openbsd_configuration.snapshot", return_value={"allowkmem": "0", "at_boot": "1"}) as check:
            result = self.observe("OpenBSD", ["setting.openbsd.memory-maps"])
            self.assertEqual(check.call_args.args[1:], ({"token": "test"},))
            self.assertEqual(result[0]["status"], "blocked")
