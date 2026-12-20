from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

from lurker_lab.environment.homebrew_bootstrap import inspect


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
