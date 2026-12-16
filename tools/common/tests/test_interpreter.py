from pathlib import Path
import tempfile
import subprocess
import sys
from types import SimpleNamespace
import unittest

from lurker_lab.common.interpreter import resolve


class InterpreterTests(unittest.TestCase):
    def test_only_configured_python_is_eligible(self):
        def shell(script, args):
            return subprocess.run(["/bin/sh", "-c", script, "probe", *args], check=True, capture_output=True)
        tools = {"python": sys.executable}
        transport = SimpleNamespace(host=SimpleNamespace(tools=tools), shell=shell)
        self.assertEqual(resolve(transport)["python"], sys.executable)
        tools["python"] = "/missing/interpreter"
        self.assertFalse(resolve(transport)["python"])

    def test_requested_uv_version_is_offline_and_cannot_fall_back(self):
        def shell(script, args):
            return subprocess.run(["/bin/sh", "-c", script, "probe", *args], check=True, capture_output=True)

        with tempfile.TemporaryDirectory() as directory:
            uv = Path(directory) / "uv"
            uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$0.args"\nexit 1\n')
            uv.chmod(0o755)
            transport = SimpleNamespace(host=SimpleNamespace(tools={"uv": str(uv)}), shell=shell)
            self.assertFalse(resolve(transport, managed_request="3.15")["python"])
            args = uv.with_suffix(".args").read_text().splitlines()
            self.assertEqual(args[-1], "3.15")
            for flag in ("--offline", "--managed-python", "--no-python-downloads", "--no-project", "--no-config"):
                self.assertIn(flag, args)
