"""Check that the fault campaign retains its terminal checks in optimized Python."""

from pathlib import Path
import subprocess
import sys
import unittest


class FolderCampaignTerminalTests(unittest.TestCase):
    def test_optimized_terminal_still_checks_exit_and_prompts(self):
        script = Path(__file__).resolve().parents[4] / "scripts" / "checks/test-folder-backends.py"
        code = """
import runpy
import sys
import unittest

terminal = runpy.run_path(sys.argv[1])["terminal"]
checks = unittest.TestCase()
with checks.assertRaisesRegex(AssertionError, "exit=7"):
    terminal(["/bin/sh", "-c", "exit 7"], timeout=5)
with checks.assertRaisesRegex(AssertionError, "Expected credential prompts"):
    terminal(["/bin/sh", "-c", "exit 0"], ("test secret",), timeout=5)
terminal(["/bin/sh", "-c", "exit 0"], timeout=5)
"""
        result = subprocess.run([sys.executable, "-O", "-c", code, str(script)],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
