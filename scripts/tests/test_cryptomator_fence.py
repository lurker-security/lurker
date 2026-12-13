from pathlib import Path
import subprocess
import sys
import unittest


class FenceChecks(unittest.TestCase):
    def test_optimized_python_cannot_skip_the_cli_digest_check(self):
        script = Path(__file__).resolve().parents[1] / "test-cryptomator-fence.py"
        probe = """
import runpy, sys
from types import SimpleNamespace
from unittest.mock import patch
module = runpy.run_path(sys.argv[1])
args = SimpleNamespace(binary=module['Path'](sys.argv[1]), backend=module['Path'](sys.argv[1]),
                       binary_sha256="0"*64, commit="a"*40, expected_uid=501)
with patch("platform.system", return_value="Darwin"), patch("os.geteuid", return_value=501), \\
        patch("tempfile.mkdtemp", side_effect=RuntimeError("fixture must not start")):
    module["run"](args)
"""
        outcome = subprocess.run([sys.executable, "-ISOB", "-c", probe, script], capture_output=True)
        self.assertNotEqual(outcome.returncode, 0)
        self.assertIn(b"AssertionError: Installed CLI digest changed", outcome.stderr)
