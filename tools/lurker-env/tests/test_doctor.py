import os
import tempfile
import unittest
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from lurker_env.common.inventory import load_site
from lurker_env.common.transport.ssh import Identity
from lurker_env.environment.inspection import inspect_native
from lurker_env.environment.profiles import load_profile

EXAMPLE = Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml"


class DoctorTests(unittest.TestCase):
    def test_read_only_inspection_does_not_require_a_prior_setup(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            host = load_site(EXAMPLE).hosts["debian"]
            host = replace(host, roots={name: str(root / name) for name in host.roots})
            identity = Identity("debian", "Linux", "x86_64", "6.1", "debian", "13", 500, directory, "m", "b", "sudo")
            profile = load_profile(host.id) | {"packages": ["bash", "libfuse-dev"]}
            tools = {"python": "/opt/python", "git": ""}
            stack.enter_context(patch.dict(os.environ))
            stack.enter_context(patch("lurker_env.environment.packages.inventory",
                                      return_value={"bash": "5.3", "libfuse-dev": None}))
            stack.enter_context(patch("lurker_env.environment.resources.measure", return_value=({}, [])))
            forbidden = [stack.enter_context(patch("lurker_env.environment.worker." + name))
                         for name in ("HostLock", "checkout_source", "private_directory")]
            probes = {
                "sdks.inspect": (host, [], {}), "tool_aliases.prepare": ([], {"id": "alias", "status": "ready"}, None),
                "probe_capabilities": [], "linux_kernel.probe": [],
                "age_probe.probe": {"id": "file.age-pq", "status": "ready"},
                "gnupg_probe.probe": [{"id": "file.gnupg-passphrase", "status": "ready"},
                                      {"id": "file.gnupg-pq", "status": "blocked"}],
                "cms_probe.probe": [{"id": "file.cms-shared", "status": "blocked"},
                                    {"id": "file.cms-mlkem-768", "status": "blocked"},
                                    {"id": "file.cms-mlkem-1024", "status": "blocked"}],
            }
            mocks = {name: stack.enter_context(patch("lurker_env.environment.worker." + name, return_value=value))
                     for name, value in probes.items()}
            result = inspect_native(host, identity, profile, tools, root)
            self.assertIsNone(result["accepted_receipt"])
            self.assertEqual([item["package"] for item in result["proposed"]], ["libfuse-dev"])
            self.assertIn("development.activation", [c.get("id") for c in result["capabilities"]])
            file_checks = {c["id"]: c["status"] for c in result["capabilities"] if c.get("id", "").startswith("file.")}
            self.assertEqual(file_checks, {"file.age-pq": "ready", "file.gnupg-passphrase": "ready",
                                           "file.cms-shared": "blocked"})
            self.assertIs(mocks["tool_aliases.prepare"].call_args.kwargs["apply"], False)
            modules = mocks["linux_kernel.probe"].call_args.kwargs["required"]
            self.assertIn("kernel.module.dm_crypt", modules)
            self.assertTrue(modules.isdisjoint({"kernel.module." + name for name in ("ufs", "apfs", "hammer2")}))
            for method in forbidden:
                method.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])
            mocks["sdks.inspect"].side_effect = ValueError("bad SDK")
            result = inspect_native(host, identity, profile, tools, root)
            self.assertEqual(result["capabilities"][-1]["status"], "blocked")
            self.assertEqual(result["capabilities"][-1]["action"], "bad SDK")
            self.assertEqual(len(result["proposed"]), 1)


class DoctorCommandTests(unittest.TestCase):
    def invoke(self, *options, offline=None, no_python=False, inventory_error=False, brew="ready", xcode="yes", host_lock=None):
        from contextlib import redirect_stdout
        from io import StringIO

        from lurker_env.common.transport.ssh import NATIVE_IDENTITIES
        from lurker_env.environment.cli import main

        def identities(hosts):
            results = {}
            for host in hosts:
                system, arch, distribution = NATIVE_IDENTITIES[host.id]
                results[host.id] = Identity(host.id, system, arch, "11.1", distribution, "", 1001, "/home/test",
                                            host.id, "boot", "sudo")
            return results, {offline: "offline"} if offline else {}

        def native(transport, python, host, identity, profile, archive, *, bootstrap):
            if inventory_error:
                raise RuntimeError("package manager unavailable")
            installed = dict.fromkeys(profile["packages"], "1.0")
            installed.update(profile.get("package_minimums", {}))
            return {"installed": installed, "proposed": [], "capabilities": [
                {"id": "tool.python", "status": "ready", "observed": {"path": python, "version": "Python 3.14"}}]}

        tools = {"python": "" if no_python else "/opt/python", "git": "/opt/git"}
        homebrew = {"state": brew, "path": "/opt/homebrew/bin/brew", "version": "Homebrew 5.0" if brew == "ready" else ""}
        developer = {"ready": xcode, "developer": "/Library/Developer/CommandLineTools" if xcode == "yes" else ""}
        output = StringIO()
        directory = self.enterContext(tempfile.TemporaryDirectory())
        site = replace(load_site(EXAMPLE), output_root=Path(directory))
        with patch("lurker_env.environment.cli.load_site", return_value=site), \
             patch("lurker_env.environment.cli.availability", return_value=host_lock or {"available": True}), \
             patch("lurker_env.environment.cli.inspect_hosts", side_effect=identities) as identify, \
             patch("lurker_env.environment.cli.ssh_options"), \
             patch("lurker_env.environment.cli.tools_identity", return_value={"commit": "test", "files": {"environment/worker.py": "fixture"}}), \
             patch("lurker_env.environment.cli.package_tools", side_effect=lambda path, version: path.write_bytes(b"zip")), \
             patch("lurker_env.environment.cli.homebrew_bootstrap.inspect", return_value=homebrew) as probe, \
             patch("lurker_env.environment.cli.xcode_bootstrap.inspect", return_value=developer), \
             patch("lurker_env.environment.cli.resolve", return_value=tools) as resolve, \
             patch("lurker_env.environment.cli.inspect_packages", side_effect=native) as inspect, \
             patch("lurker_env.environment.cli.run") as mutate, redirect_stdout(output):
            code = main(["doctor", "--config", str(EXAMPLE), *options])
            mutate.assert_not_called()
            self.assertEqual(len(identify.call_args.args[0]), 1 if "--host" in options else 11)
            self.assertEqual(probe.call_count, int("--host" not in options or "macos" in options))
            if xcode == "no":
                resolve.assert_not_called()
            if no_python or brew != "ready" or xcode == "no":
                inspect.assert_not_called()
        return code, output.getvalue()

    def test_eleven_host_output_is_ordered_and_one_offline_host_is_isolated(self):
        import json
        code, output = self.invoke("--json", offline="debian")
        self.assertEqual(code, 2)
        hosts = json.loads(output)["hosts"]
        self.assertEqual(list(hosts), list(load_site(EXAMPLE).hosts))
        self.assertEqual(hosts["debian"]["reason"], "offline")
        self.assertEqual(sum(item["status"] == "ready" for item in hosts.values()), 10)

    def test_mac_bootstrap_is_visible_without_homebrew_or_python(self):
        import json
        code, output = self.invoke("--host", "macos", "--json", no_python=True, brew="absent")
        self.assertEqual(code, 2)
        mac = json.loads(output)["hosts"]["macos"]
        self.assertEqual(mac["proposed_bootstrap"], ["homebrew", "python"])
        self.assertEqual(mac["bootstrap"]["homebrew"]["state"], "absent")
        rows = {row["name"]: row for row in mac["checks"]}
        self.assertEqual(rows["Homebrew"]["status"], "missing")
        self.assertEqual(rows["openjdk"]["status"], "unchecked")

    def test_mac_without_xcode_avoids_apple_stubs_and_still_checks_brew(self):
        code, output = self.invoke("--host", "macos", brew="absent", xcode="no")
        self.assertEqual(code, 2)
        self.assertIn("Homebrew — MISSING", output)
        self.assertIn("Xcode tools — BLOCKED", output)
        self.assertIn("python — UNCHECKED", output)

    def test_mac_broken_brew_is_not_an_install_request(self):
        import json
        code, output = self.invoke("--host", "macos", "--json", brew="broken")
        self.assertEqual(code, 2)
        mac = json.loads(output)["hosts"]["macos"]
        self.assertEqual(mac["proposed_bootstrap"], [])
        self.assertIn("Repair the installation", output)

    def test_mac_ready_brew_keeps_success_details_out_of_the_console(self):
        code, output = self.invoke("--host", "macos")
        self.assertEqual(code, 0)
        self.assertIn("DOCTOR SUCCESS", output)
        self.assertNotIn("Homebrew 5.0", output)

    def test_unavailable_package_manager_does_not_propose_reinstalling_everything(self):
        code, output = self.invoke("--host", "macos", inventory_error=True)
        self.assertEqual(code, 2)
        self.assertIn("package manager unavailable", output)
        self.assertNotIn("[x] python", output)
        self.assertIn("maven — UNCHECKED", output)
        self.assertNotIn("Run apply to request", output)

    def test_terminal_summary_reports_success_and_blocked_bootstrap(self):
        code, output = self.invoke("--host", "openbsd")
        self.assertEqual(code, 0)
        self.assertIn("DOCTOR SUCCESS", output)
        self.assertNotIn("[x] openssl", output)
        code, output = self.invoke("--host", "debian", no_python=True)
        self.assertEqual(code, 2)
        self.assertIn("python — MISSING", output)
        self.assertIn("native checks — UNCHECKED", output)

    def test_retained_lock_prevents_an_all_ready_doctor_result(self):
        code, output = self.invoke("--host", "freebsd", host_lock={"available": False,
            "problem": "Host lock held by operation setup-original (user ID 1300)."})
        self.assertEqual(code, 2)
        self.assertIn("Host lock — BLOCKED", output)
        self.assertIn("setup-original", output)
        self.assertIn("DOCTOR BLOCKED — 0 ready, 1 blocked, 0 failed", output)
