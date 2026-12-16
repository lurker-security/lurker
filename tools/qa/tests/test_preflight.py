from dataclasses import replace
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import Host
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites import preflight


class PreparedHostTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.host = Host("debian", "local", {}, {}, 1, (), False)
        self.identity = Identity("debian", "Linux", "x86_64", "6.12", "debian", "13",
                                 os.getuid(), str(self.root), "a" * 64, "boot", "/usr/bin/sudo")

    def observe(self, tools=(), *, profile=None, building=False):
        return preflight.observe_inputs(self.host, profile, self.identity,
                                        {"cache_root": self.root / "cache"}, {}, self.root, sys.executable,
                                        set(tools), set(), building)

    def test_existing_host_needs_no_receipt_package_manager_or_development_clone(self):
        with patch("lurker_lab.environment.packages.package_adapter", side_effect=AssertionError("no package database needed")):
            result = self.observe()
        self.assertTrue(result["ready"])
        self.assertEqual(result["tool_ready"], {"python": True})
        self.assertEqual(result["identity"], self.identity.record())
        self.assertEqual(result["selected"]["python"], sys.executable)
        self.assertFalse((self.root / "cache").exists())

    def test_package_qa_observes_only_runtime_tools(self):
        with (patch("lurker_lab.environment.profiles.select_tools", side_effect=AssertionError("no setup profile")),
              patch("lurker_lab.build.prerequisites.check", side_effect=AssertionError("no build checks")),
              patch.dict(os.environ, {"CARGO_HOME": "/absent"})):
            result = self.observe()
        self.assertEqual(result["tool_ready"], {"python": True})
        self.assertNotIn("CARGO_HOME", result["environment"])

    def test_source_inputs_are_rejected_before_any_probe(self):
        with patch.object(preflight, "observe", side_effect=AssertionError("unexpected host probe")):
            for options in ({"profile": {}}, {"building": True}, {"tools": ["cargo"]}, {"tools": ["git"]}):
                with self.subTest(options=options), self.assertRaisesRegex(ValueError, "package QA"):
                    self.observe(**options)

    def test_missing_runtime_tool_does_not_disable_other_cases(self):
        self.host = replace(self.host, tools={"age": "/missing/age"})
        result = self.observe(["age"])
        self.assertTrue(result["ready"])
        self.assertEqual(result["tool_ready"], {"age": False, "python": True})
        self.assertIn("tool.age", [row["id"] for row in result["capabilities"] if row["status"] == "blocked"])

    def test_linux_release_outside_upstream_profile_is_recorded(self):
        self.host = replace(self.host, id="ubuntu", tools={"age": "/missing/age"})
        self.identity = replace(self.identity, host_id="ubuntu", distribution="ubuntu", distribution_release="8.04")
        result = self.observe(["age"])
        self.assertTrue(result["ready"])
        self.assertEqual(result["issues"], [])
        self.assertEqual(result["identity"]["distribution_release"], "8.04")
        self.assertFalse(result["tool_ready"]["age"])

    def test_bsd_release_outside_upstream_profile_is_recorded(self):
        self.host = replace(self.host, id="freebsd")
        self.identity = replace(self.identity, host_id="freebsd", system="FreeBSD", arch="amd64",
                                release="14.3-RELEASE", distribution="", distribution_release="")
        result = self.observe()
        self.assertTrue(result["ready"])
        self.assertEqual(result["identity"]["release"], "14.3-RELEASE")
