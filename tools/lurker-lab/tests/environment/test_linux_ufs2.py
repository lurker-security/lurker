from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.environment.linux_ufs2 import verify_output
from lurker_lab.environment.protected_install import artifact_inventory


class UFSTests(unittest.TestCase):
    def test_cached_binary_and_notice_bytes_are_both_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "output"
            output.mkdir()
            (output / "fuse-ufs").write_bytes(b"ELF fixture")
            (output / "notice").write_text("upstream notice\n")
            atomic_json(output / "lab-inputs.json", {"fingerprint": "a" * 64,
                                                   "binary_sha256": sha256_file(output / "fuse-ufs")})
            atomic_json(root / "output-inventory.json", {"fingerprint": "a" * 64, "files": artifact_inventory(output)})
            verify_output(output, "a" * 64)
            (output / "notice").write_text("changed notice\n")
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                verify_output(output, "a" * 64)


if __name__ == "__main__":
    unittest.main()
