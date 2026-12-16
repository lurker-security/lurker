from pathlib import Path
import subprocess
import sys
import unittest


class FenceChecks(unittest.TestCase):
    def test_optimized_python_cannot_skip_the_cli_digest_check(self):
        script = Path(__file__).resolve().parents[3] / "qa" / "cases/test-cryptomator-fence.py"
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

    def test_bundle_cannot_start_a_crash_without_owning_the_child(self):
        from contextlib import redirect_stdout
        from hashlib import sha256
        from io import StringIO
        import json
        import runpy
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch

        script = Path(__file__).resolve().parents[3] / "qa" / "cases/test-cryptomator-fence.py"
        run = runpy.run_path(str(script))["run"]
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "Lurker.app/Contents/MacOS/lurker"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"test")
            args = SimpleNamespace(binary=binary, backend=binary, binary_sha256=sha256(b"test").hexdigest(),
                                   expected_uid=501, commit="0" * 40)
            output = StringIO()
            with (patch("platform.system", return_value="Darwin"), patch("os.geteuid", return_value=501),
                  patch("tempfile.mkdtemp", side_effect=AssertionError("no fixture")), redirect_stdout(output)):
                self.assertEqual(run(args), 2)
            self.assertEqual(json.loads(output.getvalue())["capability"], "owned-cryptomator-child")
