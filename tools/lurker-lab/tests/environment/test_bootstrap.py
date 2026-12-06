from pathlib import Path
from dataclasses import replace
import subprocess
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.bootstrap import bootstrap, resolve


class BootstrapTests(unittest.TestCase):
    def test_absent_configured_tools_can_reach_the_bootstrap_step(self):
        host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["debian"]
        host = replace(host, tools={"python": "/missing/native/python", "git": "/missing/native/git",
                                    "uv": "/missing/native/uv"})

        class ShellTransport:
            def __init__(self):
                self.host = host

            def shell(self, script, args):
                return subprocess.run(["/bin/sh", "-c", script, "bootstrap-test", *args], capture_output=True, check=True)

        self.assertEqual(resolve(ShellTransport()), {"python": "", "git": ""})

    def test_existing_tools_require_no_installation(self):
        host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["debian"]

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
        tools, changes = bootstrap(transport, None, {})
        self.assertEqual(changes, [])
        self.assertEqual(len(transport.shell_calls), 1)
        self.assertEqual(tools["interpreter"]["version"], [3, 13, 5])

    def test_configured_paths_are_passed_as_data(self):
        host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["macos"]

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
