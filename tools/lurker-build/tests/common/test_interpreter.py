from pathlib import Path
import tempfile
import subprocess
import sys
from types import SimpleNamespace
import unittest

from lurker_build.common.interpreter import resolve


class InterpreterTests(unittest.TestCase):
    def test_only_configured_python_is_eligible(self):
        def shell(script, args):
            return subprocess.run(["/bin/sh", "-c", script, "probe", *args], check=True, capture_output=True)
        tools = {"python": sys.executable}
        transport = SimpleNamespace(host=SimpleNamespace(tools=tools), shell=shell)
        self.assertEqual(resolve(transport)["python"], sys.executable)
        tools["python"] = "/missing/interpreter"
        self.assertFalse(resolve(transport)["python"])

    def test_versioned_native_interpreters_follow_installed_releases(self):
        with tempfile.TemporaryDirectory() as home:
            directory = Path(home, ".local/bin")
            directory.mkdir(parents=True)
            broken = directory / "python3"
            broken.write_text("#!/bin/sh\nexit 1\n")
            broken.chmod(0o700)
            for name in ("python3.98", "python3.99", "python3.99-config"):
                (directory / name).symlink_to(sys.executable)

            def shell(script, args):
                return subprocess.run(["/bin/sh", "-c", script, "probe", *args], check=True,
                                      env={"HOME": home}, capture_output=True)

            transport = SimpleNamespace(host=SimpleNamespace(tools={"uv": "/missing/uv"}), shell=shell)
            self.assertEqual(resolve(transport)["python"], str(directory / "python3.99"))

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

    def test_managed_python_uses_the_workspace_uv_and_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "work area"
            uv = root / "tools/bin/uv"
            uv.parent.mkdir(parents=True)
            uv.write_text('#!/bin/sh\nprintf "%s\\n%s\\n" "$UV_PYTHON_INSTALL_DIR" "$UV_CACHE_DIR" > "$0.args"\nexit 1\n')
            uv.chmod(0o755)

            def shell(script, args):
                return subprocess.run(["/bin/sh", "-c", script, "probe", *args], check=True, capture_output=True,
                                      env={"HOME": directory})

            host = SimpleNamespace(tools={}, roots={"temp_root": "~/work area/tmp", "cache_root": "~/work area/cache"})
            self.assertFalse(resolve(SimpleNamespace(host=host, shell=shell), managed_request="3")["python"])
            self.assertEqual(uv.with_suffix(".args").read_text().splitlines(),
                             [str(root / "tools/python"), str(root / "cache/uv")])
