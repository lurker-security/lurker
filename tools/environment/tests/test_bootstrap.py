from pathlib import Path
from dataclasses import replace
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.bootstrap import resolve


class BootstrapTests(unittest.TestCase):
    def test_all_profiles_request_only_missing_bootstrap_tools(self):
        from lurker_lab.environment.bootstrap import missing_packages
        from lurker_lab.environment.profiles import HOST_IDS, load_profile
        for name in HOST_IDS:
            with self.subTest(name=name):
                profile = load_profile(name)
                git, python, *support = profile["bootstrap"]
                self.assertIn("git", git)
                self.assertIn("python", python)
                self.assertTrue(set(support) <= set(profile["packages"]))
                self.assertEqual(missing_packages(profile, {"git": "", "python": "/opt/python"}), [git])
                self.assertEqual(missing_packages(profile, {"git": "/opt/git", "python": ""}), [python])
                self.assertEqual(missing_packages(profile, {"git": "/opt/git", "python": "/opt/python"}), [])

    def test_absent_configured_tool_paths_need_correction_before_installation(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]
        host = replace(host, tools={"python": "/missing/native/python", "git": "/missing/native/git",
                                    "uv": "/missing/native/uv"})

        class ShellTransport:
            def __init__(self):
                self.host = host

            def shell(self, script, args):
                return subprocess.run(["/bin/sh", "-c", script, "bootstrap-test", *args], capture_output=True, check=True)

        self.assertEqual(resolve(ShellTransport()), {"python": "", "git": ""})
        from lurker_lab.environment.bootstrap import invalid_paths
        self.assertEqual(invalid_paths(host, resolve(ShellTransport()), {"manager": "apt"}), ["python", "git"])

    def test_existing_tools_require_no_installation(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]

        class FakeSSH:
            def __init__(self):
                self.host = host
                self.shell_calls = []

            def shell(self, script, args=(), **kwargs):
                self.shell_calls.append(args)
                return subprocess.CompletedProcess([], 0, b"python\t/usr/bin/python3\ngit\t/usr/bin/git\n", b"")

            def python(self, path, code):
                return subprocess.CompletedProcess([], 0, b'{"python":"/usr/bin/python3","version":[3,13,5]}', b"")

        transport = FakeSSH()
        tools = resolve(transport)
        self.assertEqual(len(transport.shell_calls), 1)
        self.assertEqual(tools["interpreter"]["version"], [3, 13, 5])

    def test_mac_configured_homebrew_paths_can_be_installed(self):
        from lurker_lab.environment.bootstrap import invalid_paths
        from lurker_lab.environment.profiles import load_profile
        profile = load_profile("macos")
        tools = {"python": "", "git": ""}
        host = SimpleNamespace(tools={"python": "/opt/homebrew/bin/python3.15", "git": "/opt/homebrew/bin/git"})
        self.assertEqual(invalid_paths(host, tools, profile), [])
        host.tools["python"] = "/opt/homebrew/bin/custom-python"
        self.assertEqual(invalid_paths(host, tools, profile), ["python"])

    def test_configured_paths_are_passed_as_data(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["macos"]

        class FakeSSH:
            def __init__(self):
                self.host = host

            def shell(self, script, args):
                self.args = args
                return subprocess.CompletedProcess([], 0, b"python\t\ngit\t/usr/bin/git\n", b"")

        transport = FakeSSH()
        self.assertEqual(resolve(transport)["python"], "")
        self.assertEqual(transport.args, ["", "/opt/homebrew/bin/uv", ""])


if __name__ == "__main__":
    unittest.main()
