from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.recipes import component_proof as proof


class ComponentProofTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.target = self.directory / "fuse-ufs"
        self.target.write_bytes(b"driver")
        self.key = ("linux-ufs2", "fuse-ufs")
        self.enterContext(patch.dict(proof.COMPONENTS, {self.key: (str(self.target), "lab-inputs.json", "binary_sha256")}))
        self.enterContext(patch.object(proof, "SHARE", self.directory / "share"))
        self.protected = self.enterContext(patch.object(proof, "trusted_path"))

    def test_proof_binds_current_bytes_without_installer_files(self):
        self.assertIsNone(proof.observe_installation(*self.key))
        atomic_json(self.directory / "lab-inputs.json", {"binary_sha256": sha256_file(self.target)})
        result = proof.observe_installation(*self.key)
        self.assertEqual(result["sha256"], sha256_file(self.target))
        self.protected.assert_any_call(self.target)
        self.protected.assert_any_call(self.directory / "fragment-boundary.patch")
        self.target.write_bytes(b"different")
        self.assertIsNone(proof.observe_installation(*self.key))

    def test_damaged_package_manifest_cannot_fall_back_to_a_loose_proof(self):
        atomic_json(self.directory / "lab-inputs.json", {"binary_sha256": sha256_file(self.target)})
        atomic_json(self.directory / ".installation.json", {"role": "other"})
        with self.assertRaisesRegex(ValueError, "manifest"):
            proof.observe_installation(*self.key)
