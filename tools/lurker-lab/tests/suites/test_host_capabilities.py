from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites import host_capabilities as probes


class HostCapabilityTests(unittest.TestCase):
    def observe(self, system, names):
        return probes.native_capabilities(SimpleNamespace(tools={"python": "/bin/python"}),
                                          SimpleNamespace(system=system), {"token": "test"}, {}, None, set(names))

    def test_missing_helper_does_not_discard_other_capabilities(self):
        with patch.object(probes, "trusted_path", side_effect=FileNotFoundError("helper")), \
             patch.object(probes.linux_kernel, "probe", return_value=[{"id": "kernel.module.fuse", "status": "ready"}]), \
             patch.object(probes, "observe_installation", side_effect=AssertionError("unselected UFS2")), \
             patch.object(probes.cms_probe, "probe", side_effect=AssertionError("unselected CMS")):
            results = self.observe("Linux", ["host.linux-filesystem", "kernel.module.fuse"])
        statuses = {row["id"]: row["status"] for row in results}
        self.assertEqual(statuses["host.linux-filesystem"], "blocked")
        self.assertEqual(statuses["kernel.module.fuse"], "ready")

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
        from lurker_lab.environment.linux_ufs2 import SOURCE
        driver = {"path": "/usr/local/bin/fuse-ufs", "manifest": "/protected/manifest.json", "sha256": "a" * 64}
        with patch.object(probes, "observe_installation", return_value=driver), \
             patch.object(probes, "read_json", return_value={"upstream": SOURCE, "binary_sha256": driver["sha256"]}), \
             patch.object(probes, "sha256_file", return_value="unexpected"), patch.object(probes.subprocess, "run") as run:
            self.assertEqual(probes.corrected_driver({})["status"], "blocked")
            run.assert_not_called()

    def test_mac_checks_the_current_python_without_requesting_new_approvals(self):
        with patch("lurker_lab.environment.macos.capabilities", return_value=[]) as check:
            self.observe("Darwin", ["macos.xcode-tools"])
            self.assertEqual(check.call_args.args[1], "/bin/python")

    def test_openbsd_only_inspects_under_the_active_lock(self):
        with patch("lurker_lab.environment.openbsd.snapshot", return_value={"allowkmem": "0", "at_boot": "1"}) as check:
            result = self.observe("OpenBSD", ["setting.openbsd.memory-maps"])
            self.assertEqual(check.call_args.args[1:], ({"token": "test"},))
            self.assertEqual(result[0]["status"], "blocked")
