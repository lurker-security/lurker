from dataclasses import replace
import hashlib
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_build.common.source import package_tools
from lurker_build.engine.deb_build import ASSETS, build_deb, glibc_floor, payload_expectations
from lurker_lab.common.formats.deb_package import DEPENDENCIES
import test_workspace as fixtures
from packages.test_unix_stage import payload


@unittest.skipUnless(Path("/usr/bin/dpkg-deb").is_file(), "native Debian package tooling is required")
class NativeDebBuilderTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.source = self.fixture.root, self.fixture.source
        self.assets = {}
        for name in ASSETS:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixed integration " + name).encode())
            self.assets[name] = sha256_file(path)
        files, manifest = payload(self.fixture.product["commit"])
        manifest["native_dependencies"][0]["dependencies"] = [{"required_versions": ["GLIBC_2.9", "GLIBC_2.34"]}]
        self.stage = {"archive": self.root / "staged.tar.gz", "sha256": "3" * 64,
                      "observation": {"valid": True, "archive_sha256": "3" * 64, "manifest": manifest,
                                      "manifest_sha256": hashlib.sha256(json_bytes(manifest)).hexdigest()}}
        self.image = self.root / "image"
        self.expected = payload_expectations(self.stage, self.assets)
        for name, record in self.expected.items():
            path = self.image / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if "symlink" in record:
                path.symlink_to(record["symlink"])
            else:
                private = name.removeprefix("usr/lib/lurker/")
                if private == "share/lurker/manifest.json":
                    data = json_bytes(manifest)
                elif private in files:
                    data = files[private]
                else:
                    source = next(source for source, destination in ASSETS.items() if destination == name)
                    data = (self.source / source).read_bytes()
                path.write_bytes(data)
                path.chmod(0o755 if record["executable"] else 0o644)
        controls = self.image / "DEBIAN"
        controls.mkdir()
        dependencies = ", ".join("libc6 (>= 2.34)" if name == "libc6" else name for name in sorted(DEPENDENCIES)) + ", sudo | pkexec"
        (controls / "control").write_text("Package: lurker\nVersion: 0.1.0\nArchitecture: amd64\nMaintainer: Native fixture\nDepends: " + dependencies + "\nDescription: Native builder fixture\n")
        (controls / "control").chmod(0o644)
        self.seed = self.root / "seed.deb"
        script = self.source / "tools/lurker-build/src/packaging/build-linux-package.py"
        script.parent.mkdir(parents=True)
        script.write_text("import pathlib,shutil,sys\nshutil.copyfile(" + repr(str(self.seed)) + ",pathlib.Path(sys.argv[sys.argv.index('--output')+1]))\n")
        archive = self.root / "tools.zip"
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {"python": sys.executable},
                              tools_archive=archive, tools_sha256=packaged["sha256"])
        self.identity = SimpleNamespace(system="Linux", distribution="debian", arch="x86_64")

    def case(self):
        # A sub-operation fixture; the real B05 recipe also probes and installs.
        def configure(recipe):
            recipe["assertions"] = [item for item in recipe["assertions"] if item["id"] in {"native-package-exit", "native-package-valid"}]
        return self.fixture.case("B05", configure)

    def seed_package(self):
        for path in [self.image, *self.image.rglob("*")]:
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o755)
        subprocess.run(["/usr/bin/dpkg-deb", "--root-owner-group", "--build", str(self.image), str(self.seed)],
                       capture_output=True, check=True, timeout=30)

    def test_only_a_payload_bound_to_staging_and_frozen_assets_is_admitted(self):
        self.seed_package()
        state = {"staged": self.stage}
        result = self.case().run(lambda case: build_deb(case, self.inputs, self.identity, state, self.assets))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(state["candidate"]["files"], self.expected)
        self.assertEqual(sha256_file(state["candidate"]["path"]), result["artifact_sha256"])
        self.assertTrue(any(name.endswith("-candidate.deb") for name in result["evidence"]))

    def test_a_successful_native_wrapper_cannot_admit_changed_product_bytes(self):
        (self.image / "usr/lib/lurker/bin/lurker").write_bytes(b"changed candidate")
        self.seed_package()
        state = {"staged": self.stage}
        result = self.case().run(lambda case: build_deb(case, self.inputs, self.identity, state, self.assets))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "native-package-valid"))
        self.assertNotIn("candidate", state)

    def test_changed_integration_asset_stops_before_the_native_wrapper(self):
        (self.source / next(iter(ASSETS))).write_bytes(b"changed integration")
        case = self.case()
        with self.assertRaisesRegex(ValueError, "frozen source"):
            build_deb(case, self.inputs, self.identity, {"staged": self.stage}, self.assets)
        self.assertEqual(case.steps, [])


class NativeDependencyFloorTests(unittest.TestCase):
    def test_glibc_floor_compares_numeric_versions_and_requires_observations(self):
        self.assertEqual(glibc_floor({"native_dependencies": [{"bundled": True, "dependencies": [
            {"required_versions": ["GLIBC_2.9", "GLIBC_2.10", "GLIBC_2.4", "GLIBCXX_3.4"]}]}]}), "2.10")
        with self.assertRaisesRegex(ValueError, "no glibc"):
            glibc_floor({"native_dependencies": []})
