from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.common.source import package_tools
from lurker_lab.common.ssh import IDENTITY_PROBE, RemoteCommandError, parse_identity
from lurker_lab.environment.inspection import packages


class LocalInspection:
    def __init__(self, temporary):
        self.temporary = temporary

    def run(self, argv, *, data, timeout):
        result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout,
                                env=os.environ | {"TMPDIR": str(self.temporary)})
        if result.returncode:
            raise RemoteCommandError(result.stderr.decode(), result.returncode)
        return result


class InspectionTests(unittest.TestCase):
    def test_native_package_proposals_do_not_create_persistent_remote_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            native = root / "native"
            native.mkdir()
            host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["debian"]
            host = replace(host, roots=host.roots | {"result_root": str(root / "results")})
            identity = parse_identity(host, subprocess.check_output(["/bin/sh", "-c", IDENTITY_PROBE]))
            path = root / "tools.zip"
            package_tools(path)
            profile = {"manager": "apt", "packages": ["bash", "lurker-lab-inspection-absent"],
                       "package_pins": {"bash": "fixture-version"}, "sha256": "profile"}
            result = packages(LocalInspection(native), sys.executable, host, identity, profile, path.read_bytes())
            self.assertIsNotNone(result["installed"]["bash"])
            self.assertIsNone(result["installed"]["lurker-lab-inspection-absent"])
            self.assertEqual([(row["package"], row["action"]) for row in result["proposed"]],
                             [("bash", "reconcile-version"), ("lurker-lab-inspection-absent", "install")])
            self.assertIsNone(result["accepted_receipt"])
            self.assertEqual(list(native.iterdir()), [])
            self.assertFalse((root / "results").exists())


if __name__ == "__main__":
    unittest.main()
