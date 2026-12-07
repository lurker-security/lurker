from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.environment.freebsd_guardian import GUARDIAN_INPUTS, PINS, prepare, verify_output


class FreeBSDGuardianTests(unittest.TestCase):
    def test_completed_build_provenance_can_be_saved_without_a_cycle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operation = "20261207T003914Z-46870c06"
            output = root / "prerequisites/freebsd-guardian/recipe/outputs" / operation
            kernel = root / "prerequisites/freebsd-guardian/recipe/kernels" / operation

            def complete(name, argv, environment, journal, *, source):
                if name == "build-freebsd-guardian":
                    output.mkdir()
                    (output / "lklfuse").write_bytes(b"native fixture")
                else:
                    kernel.mkdir()
                    atomic_json(kernel / "kernel-inputs.json", {
                        "compiler_sha256": "compiler", "configuration_sha256": "config",
                        "compiled_files": {"lkl.o": "object"}})
                return {"status": "ready", "exit": 0, "source": source}

            with patch("lurker_lab.environment.freebsd_guardian.fingerprint", return_value=("recipe", {"files": {}})), \
                 patch("lurker_lab.environment.freebsd_guardian.shutil.disk_usage", return_value=SimpleNamespace(free=20 * 1024**3)), \
                 patch("lurker_lab.environment.freebsd_guardian.observe_installation", side_effect=[None, {"path": "installed"}]), \
                 patch("lurker_lab.environment.freebsd_guardian.verify_output"), \
                 patch("lurker_lab.environment.freebsd_guardian.marker", return_value=True), \
                 patch("lurker_lab.environment.freebsd_guardian.command", side_effect=complete), \
                 patch("lurker_lab.environment.freebsd_guardian.install", return_value={"observed": {"changed": False}}):
                changes, capability, _ = prepare(
                    SimpleNamespace(tools={"python": "python3"}), SimpleNamespace(system="FreeBSD"),
                    {"cache_root": str(root)}, root, {"commit": "original"}, {}, {},
                    {"operation": operation}, root, apply=True)
            proof = read_json(output / "lab-inputs.json")
            self.assertEqual(proof["build"]["source"]["source"]["commit"], "original")
            self.assertNotIn("build", proof["build"]["source"])
            self.assertEqual(proof["kernel"]["object_sha256"], "object")
            self.assertEqual(capability["status"], "ready")
            self.assertEqual(changes, [])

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
