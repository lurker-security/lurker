from dataclasses import replace
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch
import unittest

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_build.common.source import package_tools
from lurker_build.engine.pkg_build import build_pkg, payload_expectations
from packages.test_pkg_package import expected_payload
import test_workspace as fixtures


@unittest.skipUnless(platform.system() in {"FreeBSD", "DragonFly"} and Path("/usr/local/sbin/pkg").is_file(), "native BSD pkg tooling is required")
class NativePkgBuilderTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.source = self.fixture.root, self.fixture.source
        self.identity = SimpleNamespace(system=platform.system(), arch=platform.machine())
        self.data, files = expected_payload()
        manifest = {"source_commit": self.fixture.product["commit"], "os": self.identity.system, "architecture": self.identity.arch,
                    "files": {name.removeprefix("usr/local/"): record for name, record in files.items() if name != "usr/local/share/lurker/manifest.json"}}
        self.data["usr/local/share/lurker/manifest.json"] = json_bytes(manifest)
        archive = self.root / "controlled-stage.tar.gz"
        archive.write_bytes(b"native builder protocol fixture; not a product staging archive")
        self.stage = {"archive": archive, "sha256": sha256_file(archive), "observation": {"valid": True,
                      "archive_sha256": sha256_file(archive), "source_commit": self.fixture.product["commit"],
                      "manifest": manifest, "manifest_sha256": hashlib.sha256(json_bytes(manifest)).hexdigest()}}
        self.expected = payload_expectations(self.stage, self.fixture.product, self.identity)
        self.abi = subprocess.check_output(["/usr/local/sbin/pkg", "config", "ABI"], text=True).strip()
        self.altabi = subprocess.check_output(["/usr/local/sbin/pkg", "config", "ALTABI"], text=True).strip()
        self.release = subprocess.check_output(["/sbin/sysctl", "-n", "kern.osreldate"], text=True).strip()
        self.native = {"abi": self.abi, "altabi": self.altabi, "osreldate": self.release, "dependencies": {}}
        for name, record in self.expected.items():
            path = self.root / "image" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if "symlink" in record:
                path.symlink_to(record["symlink"])
            else:
                path.write_bytes(self.data[name])
                path.chmod(0o755 if record["executable"] else 0o644)
        meta = self.root / "meta"
        meta.mkdir()
        (meta / "+MANIFEST").write_text(json.dumps({"name": "lurker", "version": "0.1.0", "origin": "security/lurker", "prefix": "/usr/local", "abi": self.abi,
            "comment": "Native fixture", "maintainer": "Lurker maintainers", "desc": "Native builder protocol fixture", "categories": ["security"],
            "licenses": ["GPLv3"], "deps": {}, "annotations": {self.identity.system + "_version": self.release}}))
        plist = self.root / "plist"
        plist.write_text("@owner root\n@group wheel\n" + "\n".join(name.removeprefix("usr/local/") for name in sorted(self.expected)) + "\n")
        self.create_argv = ["/usr/local/sbin/pkg", "create", "-f", "txz", "-m", str(meta), "-p", str(plist),
                            "-r", str(self.root / "image"), "-o", str(self.root)]
        self.seed = self.root / "lurker-0.1.0.pkg"
        script = self.source / "tools/lurker-build/src/packaging/build-bsd-package.py"
        script.parent.mkdir(parents=True)
        script.write_text("import pathlib,shutil,sys\nshutil.copyfile(" + repr(str(self.seed)) + ",pathlib.Path(sys.argv[sys.argv.index('--output')+1]))\n")
        tools = self.root / "tools.zip"
        packaged = package_tools(tools)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {"python": sys.executable},
                              tools_archive=tools, tools_sha256=packaged["sha256"])

    def run_builder(self):
        subprocess.run(self.create_argv, capture_output=True, timeout=30, check=True)
        def configure(recipe):
            recipe["assertions"] = [item for item in recipe["assertions"] if item["id"] in {"native-package-exit", "native-package-valid"}]
        state = {"staged": self.stage}
        with patch("lurker_build.engine.pkg_build.observe_inputs", return_value=self.native):
            result = self.fixture.case("B05", configure).run(lambda case: build_pkg(case, self.inputs, self.identity, state))
        return result, state

    def test_only_a_package_bound_to_verified_native_staging_is_published(self):
        result, state = self.run_builder()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(state["candidate"]["files"], self.expected)
        self.assertEqual(sha256_file(state["candidate"]["path"]), result["artifact_sha256"])

    def test_wrapper_success_cannot_admit_changed_product_bytes(self):
        (self.root / "image/usr/local/bin/lurker").write_bytes(b"changed candidate")
        result, state = self.run_builder()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "native-package-valid"))
        self.assertNotIn("candidate", state)

    def test_wrong_source_or_native_platform_is_rejected_before_wrapper_execution(self):
        for key, value in (("source_commit", "f" * 40), ("os", "Linux")):
            manifest = self.stage["observation"]["manifest"]
            previous, manifest[key] = manifest[key], value
            with self.assertRaisesRegex(ValueError, "verified stage"):
                payload_expectations(self.stage, self.fixture.product, self.identity)
            manifest[key] = previous
