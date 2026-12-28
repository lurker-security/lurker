from dataclasses import replace
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lurker-env/src"))

from lurker_lab.common.commands import command_environment
from lurker_lab.common.inventory import HOST_IDS, Host
from lurker_lab.common.transport.ssh import Identity, NATIVE_IDENTITIES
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
        with patch("lurker_env.environment.packages.inventory", side_effect=AssertionError("no package database needed")):
            result = self.observe()
        self.assertTrue(result["ready"])
        self.assertEqual(result["tool_ready"], {"python": True})
        self.assertEqual(result["identity"], self.identity.record())
        self.assertEqual(result["selected"]["python"], sys.executable)
        self.assertFalse((self.root / "cache").exists())

    def test_package_qa_observes_only_runtime_tools(self):
        with (patch("lurker_env.environment.profiles.select_tools", side_effect=AssertionError("no setup profile")),
              patch("lurker_build.engine.prerequisites.check", side_effect=AssertionError("no build checks")),
              patch.dict(os.environ, {"CARGO_HOME": "/absent"})):
            result = self.observe()
        self.assertEqual(result["tool_ready"], {"python": True})
        self.assertNotIn("CARGO_HOME", result["environment"])

    def test_final_inputs_before_installation_on_each_host(self):
        for name in HOST_IDS:
            with self.subTest(host=name), patch.dict(os.environ, {"RUSTFLAGS": "unused", "CARGO_HOME": "/unused"}):
                job = self.root / name
                job.mkdir()
                temporary = {"path": str(job / "short")}
                roots = {"cache_root": job / "cache", "temp_root": job / "tmp"}
                identity = replace(self.identity, host_id=name, system=NATIVE_IDENTITIES[name][0])
                host = replace(self.host, id=name, tools={"cargo": "/build-only/bin/cargo"})
                observed = preflight.observe_inputs(host, None, identity, roots, {}, job,
                                                    sys.executable, set(), set(), False)
                inputs = preflight.worker_environment(observed["environment"], temporary, job)
                self.assertEqual(set(inputs), {"PATH", "HOME", "TMPDIR", "XDG_CACHE_HOME", "PYTHONDONTWRITEBYTECODE"})
                self.assertEqual(inputs["TMPDIR"], temporary["path"])
                self.assertNotIn("/unused/bin", inputs["PATH"].split(os.pathsep))
                self.assertNotIn("/build-only/bin", inputs["PATH"].split(os.pathsep))
                self.assertNotIn(".cargo/bin", inputs["PATH"])
                self.assertEqual(command_environment(inputs)["LC_ALL"], "C")
                self.assertEqual(preflight.worker_environment(inputs, temporary, job), inputs)
                with self.assertRaisesRegex(ValueError, "CARGO_HOME"):
                    preflight.worker_environment(inputs | {"CARGO_HOME": "unused"}, temporary, job)
                for path in ("/bin::/usr/bin", ".:/bin", "/bin:relative"):
                    with self.assertRaisesRegex(ValueError, "PATH"):
                        preflight.worker_environment(inputs | {"PATH": path}, temporary, job)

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

    def test_file_tools_prefer_explicit_site_paths_then_private_sdks(self):
        cache = self.root / "cache/sdks"
        for name in ("gpg", "openssl"):
            path = cache / name / "1.0/bin" / name
            path.parent.mkdir(parents=True)
            path.write_text("#!/bin/sh\necho test\n")
            path.chmod(0o700)
        self.host = replace(self.host, tools={"gpg": "/configured/gpg"})
        result = self.observe(["gpg", "openssl"])
        self.assertEqual(result["selected"]["openssl"], str(cache / "openssl/1.0/bin/openssl"))
        self.assertFalse(result["tool_ready"]["gpg"])

    def test_openbsd_uses_ports_openssl_for_file_cases_only(self):
        host = replace(self.host, id="openbsd")
        with patch.object(preflight.shutil, "which", return_value="/usr/local/bin/eopenssl40") as which:
            self.assertEqual(preflight.file_tools(host, set(), self.root), {})
            which.assert_not_called()
            self.assertEqual(preflight.file_tools(host, {"openssl"}, self.root), {"openssl": which.return_value})
            which.assert_called_once_with("eopenssl40", path="/usr/local/bin")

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
