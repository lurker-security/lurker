from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.environment.netbsd_fuse_build import LIBRARIES, PATCHED, REVISION, verify_output


class NetBSDFuseBuildTests(unittest.TestCase):
    def fixture(self, root):
        corrected = {}
        for name in PATCHED:
            target = root / "source" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"corrected native userspace source")
            corrected[name] = sha256_file(target)
        (root / "applied.patch").write_bytes(b"reviewed patch fixture")
        for name in LIBRARIES:
            (root / name).write_bytes(b"native library " + name.encode())
        identity = SimpleNamespace(release="11.1", arch="amd64")
        headers = {"/usr/include/puffs.h": "header"}
        inputs = {"context": {"sdk_headers": headers}}
        manifest = {"schema": 1, "kind": "netbsd-fuse-host-prerequisite", "os": "NetBSD", "release": "11.1",
                    "architecture": "amd64", "upstream_commit": REVISION, "patch_sha256": sha256_file(root / "applied.patch"),
                    "patched_sources": corrected, "features": {symbol: version for symbol, version in LIBRARIES.values()},
                    "sdk_headers": headers, "libraries": {name: sha256_file(root / name) for name in LIBRARIES},
                    "original_sources": {name: "original" for name in corrected}}
        atomic_json(root / "manifest.json", manifest)
        return identity, inputs, manifest, corrected

    def test_output_requires_reviewed_pins_native_headers_and_complete_payload(self):
        for mutation in (None, "pin", "headers", "policy", "library", "source", "missing-source"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                identity, inputs, manifest, corrected = self.fixture(root)
                digest = manifest["patch_sha256"]
                if mutation == "pin":
                    manifest["upstream_commit"] = "foreign"
                elif mutation == "headers":
                    manifest["sdk_headers"] = {}
                elif mutation == "policy":
                    manifest["features"] = {}
                elif mutation == "library":
                    (root / "librefuse.so.2").write_bytes(b"changed library")
                elif mutation == "source":
                    (root / "source" / next(iter(corrected))).write_bytes(b"changed source")
                elif mutation == "missing-source":
                    manifest["original_sources"] = {}
                atomic_json(root / "manifest.json", manifest)
                with patch("lurker_lab.environment.netbsd_fuse_build.PATCHED", corrected), \
                     patch("lurker_lab.environment.netbsd_fuse_build.PATCH_SHA256", digest):
                    if mutation is None:
                        self.assertEqual(verify_output(root, identity, inputs), manifest)
                    else:
                        with self.assertRaises(ValueError):
                            verify_output(root, identity, inputs)


if __name__ == "__main__":
    unittest.main()
