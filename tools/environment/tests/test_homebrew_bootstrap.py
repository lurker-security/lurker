import base64
import hashlib
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import read_json
from lurker_lab.common.transport.ssh import RemoteCommandError
from lurker_lab.environment.homebrew_bootstrap import INSTALL, inspect, prepare


MAC = SimpleNamespace(system="Darwin", arch="arm64", machine="mac", boot="boot", uid=501)
ABSENT = {"path": "/opt/homebrew/bin/brew", "state": "absent"}
READY = ABSENT | {"state": "ready"}


class HomebrewBootstrapTests(unittest.TestCase):
    def test_probe_reports_absent_partial_wrong_prefix_and_working_brew(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory)
            brew = prefix / "bin/brew"

            def shell(script):
                return subprocess.run(["/bin/sh", "-c", script.replace("/opt/homebrew", directory)],
                                      check=True, capture_output=True)

            transport = SimpleNamespace(shell=shell)
            self.assertEqual(inspect(transport)["state"], "absent")
            (prefix / "Library/Homebrew").mkdir(parents=True)
            self.assertEqual(inspect(transport)["state"], "broken")
            brew.parent.mkdir()
            brew.write_text("#!/bin/sh\necho /usr/local\n")
            brew.chmod(0o700)
            self.assertEqual(inspect(transport)["state"], "broken")
            brew.write_text('#!/bin/sh\nset -eu\ntest "$HOMEBREW_NO_AUTO_UPDATE" = 1\n'
                            'case "$1" in\n--prefix) echo ' + directory + ';;\n'
                            '--version) echo "Homebrew 5.0"; echo "detail";;\n*) exit 1;;\nesac\n')
            self.assertEqual(inspect(transport), READY | {"version": "Homebrew 5.0"})

    def test_existing_prefix_does_not_download_or_install(self):
        with patch("lurker_lab.environment.homebrew_bootstrap.inspect", return_value=READY), \
             patch("lurker_lab.environment.homebrew_bootstrap.fetch_pinned") as fetch, \
             patch("lurker_lab.environment.homebrew_bootstrap.bootstrap_jobs.run") as run:
            self.assertEqual(prepare(Mock(), MAC, root=None, token=None, journal=None), [])
            fetch.assert_not_called()
            run.assert_not_called()

    def test_missing_prefix_installs_once_and_reuses_a_completed_job_on_resume(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "installer"
            archive.write_bytes(b"official installer fixture\n")
            pin = {"sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "bytes": archive.stat().st_size,
                   "commit": "fixed", "url": "https://example.invalid/install.sh"}
            journal = root / "homebrew.json"
            state = {"status": "terminal", "exit": 0}

            def install(transport, job, token, script, arguments):
                self.assertEqual(read_json(journal)["installer"], pin)
                self.assertEqual(job, "/work/bootstrap/op-homebrew")
                self.assertEqual(script, INSTALL)
                self.assertEqual(base64.b64decode(arguments[0]), archive.read_bytes())
                self.assertEqual(arguments[1:], [pin["sha256"], str(pin["bytes"])])
                return state

            with patch("lurker_lab.environment.homebrew_bootstrap.inspect", side_effect=[ABSENT, READY, READY, ABSENT]), \
                 patch("lurker_lab.environment.homebrew_bootstrap.INSTALLER", pin), \
                 patch("lurker_lab.environment.homebrew_bootstrap.fetch_pinned", return_value=archive), \
                 patch("lurker_lab.environment.homebrew_bootstrap.bootstrap_jobs.run", side_effect=install) as run:
                first = prepare(Mock(), MAC, root="/work/bootstrap/op-homebrew", token="a" * 32, journal=journal)
                second = prepare(Mock(), MAC, root="/work/bootstrap/op-homebrew", token="a" * 32, journal=journal)
                with self.assertRaisesRegex(RemoteCommandError, "Restore the completed"):
                    prepare(Mock(), MAC, root="/work/bootstrap/op-homebrew", token="a" * 32, journal=journal)
            self.assertEqual(first, second)
            run.assert_called_once()
            self.assertEqual(first[0]["owner"], 501)
            self.assertEqual(read_json(journal)["status"], "ready")

    def test_mac_apply_installs_homebrew_independently_of_python_and_rechecks_before_use(self):
        from lurker_lab.environment import bootstrap
        from lurker_lab.environment.profiles import load_profile

        profile = load_profile("macos")
        ready = {"python": "/opt/homebrew/bin/python3", "git": "/usr/bin/git"}
        identity = SimpleNamespace(**vars(MAC), sudo="/usr/bin/sudo")
        for has_python in (True, False):
            with self.subTest(has_python=has_python), tempfile.TemporaryDirectory() as directory:
                archive = Path(directory) / "installer"
                archive.write_bytes(b"installer fixture")
                steps = []

                def install(transport, job, token, script, arguments):
                    if script == INSTALL:
                        self.assertEqual(job, "/work/bootstrap/first-homebrew")
                        steps.append("homebrew")
                    else:
                        self.assertEqual(script, bootstrap.INSTALL)
                        self.assertEqual(arguments, [identity.sudo, "brew", profile["bootstrap"][1]])
                        steps.append("python")
                    return {"status": "terminal", "exit": 0}

                def resolve(transport):
                    self.assertIn("homebrew", steps)
                    return ready if has_python or "python" in steps else ready | {"python": ""}

                with patch("lurker_lab.environment.xcode_bootstrap.inspect", return_value={"ready": "yes"}), \
                     patch("lurker_lab.environment.homebrew_bootstrap.inspect", side_effect=[ABSENT, READY, READY]), \
                     patch("lurker_lab.environment.homebrew_bootstrap.fetch_pinned", return_value=archive) as fetch, \
                     patch("lurker_lab.environment.bootstrap.resolve", side_effect=resolve), \
                     patch("lurker_lab.environment.bootstrap.bootstrap_jobs.run", side_effect=install):
                    for operation in ("first", "repeat"):
                        tools, changes = bootstrap.bootstrap(Mock(), identity, profile, token="a" * 32,
                                                             root="/work/bootstrap/" + operation,
                                                             journal=Path(directory) / operation / "bootstrap.json")
                        self.assertEqual(tools, ready)
                        if operation == "repeat":
                            self.assertEqual(changes, [])
                        else:
                            self.assertEqual(changes[0]["id"], "bootstrap.homebrew")
                    fetch.assert_called_once()
                self.assertEqual(steps, ["homebrew"] if has_python else ["homebrew", "python"])

    def test_broken_existing_prefix_requires_repair_without_running_installer(self):
        with patch("lurker_lab.environment.homebrew_bootstrap.inspect", return_value=ABSENT | {"state": "broken"}), \
             patch("lurker_lab.environment.homebrew_bootstrap.bootstrap_jobs.run") as run:
            with self.assertRaisesRegex(RemoteCommandError, "existing /opt/homebrew"):
                prepare(Mock(), MAC, root=None, token=None, journal=None)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
