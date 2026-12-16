import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[3] / "qa" / "cases/test-openbsd-package-signatures.py"
SPEC = importlib.util.spec_from_file_location("openbsd_signature_script", SCRIPT)
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class SignatureWorkerTests(unittest.TestCase):
    def test_failed_native_check_preserves_command_prefix_and_cleanup(self):
        def failure(package, output):
            output.mkdir()
            (output / "modified.exit").write_text("0\n")
            (output / "trust-removed").touch()
            raise NATIVE.SignatureMismatch("modified package was accepted")

        with patch.object(NATIVE, "verify_package", side_effect=failure):
            result = NATIVE.worker_observation(Path("example.tgz"))
        self.assertEqual(result["commands"], {"modified.exit": "0\n"})
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "clean"))

    def test_unconfirmed_trust_removal_is_never_clean(self):
        with patch.object(NATIVE, "verify_package", side_effect=OSError("trust entry changed")):
            result = NATIVE.worker_observation(Path("example.tgz"))
        self.assertEqual((result["status"], result["cleanup"]), ("ERROR", "unknown"))
