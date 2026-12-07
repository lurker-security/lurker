from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.environment.freebsd_guardian import GUARDIAN_INPUTS, PINS, verify_output


class FreeBSDGuardianTests(unittest.TestCase):
    def test_source_and_binary_mismatches_stop_before_administrator_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lklfuse").write_bytes(b"native ELF fixture")
            source = {name: "a" * 64 for name in GUARDIAN_INPUTS}
            manifest = PINS | {"guardian_inputs": source, "binary_sha256": sha256_file(root / "lklfuse")}
            atomic_json(root / "host-tool.json", manifest)
            with patch("lurker_lab.environment.freebsd_guardian.marker", return_value=True):
                verify_output(root, {"inputs": {"files": source}}, {})
                atomic_json(root / "host-tool.json", manifest | {"guardian_inputs": {}})
                with self.assertRaisesRegex(ValueError, "header input"):
                    verify_output(root, {"inputs": {"files": source}}, {})
                atomic_json(root / "host-tool.json", manifest | {"guardian_protocol": "freebsd-lkl-guardian-4"})
                with self.assertRaisesRegex(ValueError, "approved"):
                    verify_output(root, {"inputs": {"files": source}}, {})
                atomic_json(root / "host-tool.json", manifest)
                (root / "lklfuse").write_bytes(b"changed binary")
                with self.assertRaisesRegex(ValueError, "administrator"):
                    verify_output(root, {"inputs": {"files": source}}, {})


if __name__ == "__main__":
    unittest.main()
