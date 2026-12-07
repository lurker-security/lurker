from pathlib import Path
from dataclasses import replace
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.common.inventory import load_site
from lurker_lab.environment.bootstrap import bootstrap, resolve


class BootstrapTests(unittest.TestCase):
    def test_resume_collects_the_original_install_before_resolving_new_tools(self):
        with tempfile.TemporaryDirectory() as temporary:
            journal = Path(temporary) / "bootstrap.json"
            identity = SimpleNamespace(system="Linux", uid=1401, machine="machine", boot="boot", sudo="/usr/bin/sudo")
            profile = {"manager": "apt", "bootstrap": ["git", "python3"]}
            absent = {"python": "", "git": ""}
            present = {"python": "/usr/bin/python3", "git": "/usr/bin/git"}
            state = {"status": "terminal", "exit": 0, "root": "/work/bootstrap/op"}
            with patch("lurker_lab.environment.bootstrap.resolve", side_effect=[absent, present, present]) as resolve_tools, \
                 patch("lurker_lab.environment.bootstrap.bootstrap_jobs.run", return_value=state) as run_job:
                first = bootstrap(None, identity, profile, root=state["root"], token="a" * 32, journal=journal)
                second = bootstrap(None, identity, profile, root=state["root"], token="a" * 32, journal=journal)
            self.assertEqual(first, second)
            self.assertEqual(resolve_tools.call_count, 3)
            self.assertEqual(run_job.call_count, 2)
            self.assertEqual(read_json(journal)["before"], absent)
            with patch("lurker_lab.environment.bootstrap.bootstrap_jobs.run") as run_job:
                with self.assertRaisesRegex(ValueError, "resume inputs"):
                    bootstrap(None, identity, profile | {"bootstrap": ["other"]}, root=state["root"],
                              token="a" * 32, journal=journal)
                run_job.assert_not_called()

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
