from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.environment.netbsd_fuse import prepare


class ManagedNetBSDFuseTests(unittest.TestCase):
    def test_repeat_keeps_original_build_identity_without_compiling_or_elevating(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = {"fingerprint": "original", "inputs": {"files": {"recipe": "a"},
                        "context": {"platform": "NetBSD", "packages": {"cc": "one"}}}, "source": {"tools_commit": "original-tools"}}
            requested = {"files": {"recipe": "a"}, "context": {"platform": "NetBSD", "packages": {"cc": "two"}}}
            atomic_json(root / "lab-inputs.json", original)
            installed = {"manifest": str(root / ".installation.json")}
            with patch("lurker_lab.environment.netbsd_fuse.netbsd_library_install.observe", return_value=installed), \
                 patch("lurker_lab.environment.netbsd_fuse.netbsd_fuse_build.recipe_inputs", return_value=("requested", requested)), \
                 patch("lurker_lab.environment.netbsd_fuse.netbsd_fuse_probe.probe", return_value={"status": "ready", "observed": {}}), \
                 patch("lurker_lab.environment.netbsd_fuse.netbsd_fuse_build.build") as build, \
                 patch("lurker_lab.environment.netbsd_fuse.netbsd_library_install.execute") as install:
                changes, capability, record = prepare(None, SimpleNamespace(system="NetBSD"), {}, None, None, {}, {}, {}, root, apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(capability["status"], "ready")
            self.assertEqual(record["origin"], original)
            self.assertEqual(record["fingerprint"], "original")
            self.assertEqual(record["requested_fingerprint"], "requested")
            build.assert_not_called()
            install.assert_not_called()

    def test_verify_without_accepted_provenance_does_not_install(self):
        with tempfile.TemporaryDirectory() as temporary, \
             patch("lurker_lab.environment.netbsd_fuse.netbsd_library_install.observe", return_value=None), \
             patch("lurker_lab.environment.netbsd_fuse.netbsd_fuse_probe.probe", return_value={"status": "ready", "observed": {}}), \
             patch("lurker_lab.environment.netbsd_fuse.netbsd_fuse_build.build") as build, \
             patch("lurker_lab.environment.netbsd_fuse.netbsd_library_install.execute") as install:
            _, capability, _ = prepare(None, SimpleNamespace(system="NetBSD"), {}, None, None, {}, {}, {}, temporary, apply=False)
            self.assertEqual(capability["status"], "blocked")
            build.assert_not_called()
            install.assert_not_called()


if __name__ == "__main__":
    unittest.main()
