from dataclasses import replace
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import Host
from lurker_lab.common.ssh import Identity
from lurker_lab.environment.profiles import load_profile
from lurker_lab.suites import preflight


class PreparedHostTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.host = Host("debian", "local", {}, {}, 1, (), False)
        self.identity = Identity("debian", "Linux", "x86_64", "6.12", "debian", "13",
                                 os.getuid(), str(self.root), "a" * 64, "boot", "/usr/bin/sudo")

    def observe(self, tools=(), required=(), building=False):
        return preflight.observe_inputs(self.host, load_profile(self.host.id), self.identity,
                                         {"cache_root": self.root / "cache"}, {}, self.root, sys.executable,
                                         set(tools), set(required), building)

    def test_existing_host_needs_no_receipt_package_manager_or_development_clone(self):
        with patch.object(preflight, "package_adapter", side_effect=AssertionError("no package database needed")):
            result = self.observe()
        self.assertTrue(result["ready"])
        self.assertTrue(result["tool_ready"]["python"])
        self.assertTrue(result["tool_ready"]["git"])
        self.assertEqual(result["identity"], self.identity.record())
        self.assertEqual(result["selected"]["python"], sys.executable)
        self.assertFalse((self.root / "cache").exists())

    def test_missing_compiler_does_not_disable_other_cases(self):
        self.host = replace(self.host, tools={"cargo": "/missing/cargo"})
        result = self.observe(["cargo"])
        self.assertTrue(result["ready"])
        self.assertFalse(result["tool_ready"]["cargo"])
        self.assertTrue(result["tool_ready"]["git"])

    def test_arch_build_ignores_unrelated_changes_to_installed_packages(self):
        self.host = replace(self.host, id="archlinux")
        self.identity = replace(self.identity, host_id="archlinux", distribution="arch", distribution_release="")
        with patch.object(preflight, "package_adapter", side_effect=AssertionError("no package pins")), \
             patch("lurker_lab.environment.arch_packages.inventory", side_effect=AssertionError("no global lock")):
            result = self.observe(building=True)
        self.assertTrue(result["ready"])
        self.assertTrue(any(row["id"] == "build.packager" for row in result["capabilities"]))

    def test_linux_release_outside_upstream_profile_is_recorded(self):
        self.host = replace(self.host, id="ubuntu", tools={"cargo": "/missing/cargo"})
        self.identity = replace(self.identity, host_id="ubuntu", distribution="ubuntu", distribution_release="8.04")
        result = self.observe(["cargo"])
        self.assertTrue(result["ready"])
        self.assertEqual(result["issues"], [])
        self.assertEqual(result["identity"]["distribution_release"], "8.04")
        self.assertFalse(result["tool_ready"]["cargo"])

    def test_bsd_release_outside_upstream_profile_is_recorded(self):
        self.host = replace(self.host, id="freebsd")
        self.identity = replace(self.identity, host_id="freebsd", system="FreeBSD", arch="amd64",
                                release="14.3-RELEASE", distribution="", distribution_release="")
        result = self.observe()
        self.assertTrue(result["ready"])
        self.assertEqual(result["identity"]["release"], "14.3-RELEASE")

    def test_wrong_pinned_version_blocks_build_only(self):
        self.host = replace(self.host, id="openbsd")
        self.identity = replace(self.identity, system="OpenBSD", host_id="openbsd", release="8.0")
        with patch.object(preflight, "package_adapter") as packages:
            packages.return_value.installed.return_value = "wrong-version"
            result = self.observe(building=True)
        records = {row["id"]: row for row in result["capabilities"]}
        self.assertEqual(records["package.openssl"]["observed"], "wrong-version")
        self.assertEqual(records["build.prerequisites"]["status"], "blocked")

    def test_go_runtime_notice_is_checked_on_the_current_fedora_compiler(self):
        self.host = replace(self.host, id="fedora", tools={"go": sys.executable})
        self.identity = replace(self.identity, host_id="fedora", distribution="fedora", distribution_release="44")
        go = {"version": "go version go1.26.1 linux/amd64", "exit": 0, "sha256": "f" * 64, "runtime_license": None}
        with patch.object(preflight.go_sdk, "observe_go", return_value=go):
            result = self.observe(["go"], ["sdk.go-runtime-license"])
        self.assertTrue(result["ready"])
        records = {row["id"]: row for row in result["capabilities"]}
        self.assertTrue(result["tool_ready"]["go"])
        self.assertEqual(records["sdk.go-runtime-license"]["status"], "blocked")
