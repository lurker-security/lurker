"""Check all checkout launchers without installing their dependencies or contacting hosts."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
import venv
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
LAUNCHERS = {
    "lurker-env/lurker_env.py": "lurker_env/environment/cli.py",
    "lurker-build/lurker_build.py": "lurker_build/engine/cli.py",
    "lurker-test-suites/lurker_test.py": "lurker_lab/suites/cli.py",
}
PROBE = """
import json, os, shutil, sys

def main():
    print(json.dumps([sys.prefix, os.environ.get("VIRTUAL_ENV"), shutil.which("python"),
                      sys.dont_write_bytecode, sys.argv[1:], os.getcwd()]))
"""


class LauncherTests(unittest.TestCase):
    def test_local_python_and_subprocess_path_from_another_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            outer = root / ".venv"
            local = root / "tool with spaces" / ".venv"
            for env in (outer, local):
                venv.EnvBuilder(symlinks=True).create(env)
            environment = dict(
                os.environ, VIRTUAL_ENV=str(outer), PATH=str(outer / "bin") + os.pathsep + os.defpath
            )
            for script, module in LAUNCHERS.items():
                with self.subTest(script=script):
                    launcher = shutil.copy(TOOLS / script, local.parent)
                    probe = local.parent / "src" / module
                    probe.parent.mkdir(parents=True)
                    probe.write_text(PROBE)
                    args = ["web", "--config", "site with spaces.toml"]
                    output = subprocess.check_output(
                        [outer / "bin/python", "-IB", launcher, *args],
                        cwd=root,
                        env=environment,
                        timeout=10,
                    )
                    self.assertEqual(
                        json.loads(output),
                        [
                            str(local),
                            str(local),
                            str(local / "bin/python"),
                            True,
                            args,
                            str(root),
                        ],
                    )


if __name__ == "__main__":
    unittest.main()
