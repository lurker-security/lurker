from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.common.source import package_tools
from lurker_lab.common.transport.ssh import IDENTITY_PROBE, NATIVE_IDENTITIES, RemoteCommandError, parse_identity, probe_fields
from lurker_lab.environment.inspection import packages
from lurker_lab.environment.profiles import load_profile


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
            site = load_site(Path(__file__).resolve().parents[2] / "common/tests/fixtures/local-site.toml")
            raw = subprocess.check_output(["/bin/sh", "-c", IDENTITY_PROBE])
            fields = probe_fields(site.hosts["debian"], raw)
            native = (fields["system"], fields["arch"], fields.get("ID", ""))
            host_id = next((name for name, (system, arch, distribution) in NATIVE_IDENTITIES.items()
                            if native[:2] == (system, arch) and (not distribution or native[2] == distribution)), None)
            if host_id is None:
                self.skipTest("the tool test requires one supported native build host")
            if fields.get("uid") == "0" or fields.get("sudo_uid") != "0":
                self.skipTest("native inspection requires an ordinary build-host account with passwordless sudo")
            host = site.hosts[host_id]
            host = replace(host, roots=host.roots | {"result_root": str(root / "results")})
            identity = parse_identity(host, raw)
            path = root / "tools.zip"
            package_tools(path)
            manager = load_profile(host.id)["manager"]
            installed = {"emerge": "app-shells/bash", "brew": "cmake"}.get(manager, "bash")
            profile = {"manager": manager, "packages": [installed, "lurker-lab-inspection-absent"],
                       "package_pins": {installed: "fixture-version"}, "sha256": "profile"}
            result = packages(LocalInspection(root / "native"), sys.executable, host, identity, profile, path.read_bytes())
            self.assertIsNotNone(result["installed"][installed])
            self.assertIsNone(result["installed"]["lurker-lab-inspection-absent"])
            self.assertEqual([(row["package"], row["action"]) for row in result["proposed"]],
                             [(installed, "reconcile-version"), ("lurker-lab-inspection-absent", "install")])
            self.assertIsNone(result["accepted_receipt"])
            self.assertEqual(list((root / "native").iterdir()), [])
            self.assertFalse((root / "results").exists())


if __name__ == "__main__":
    unittest.main()
