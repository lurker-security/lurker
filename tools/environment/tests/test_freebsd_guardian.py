from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.environment.build_inputs import fingerprint, script_input
from lurker_lab.environment.freebsd_guardian import BUILDER, PINS, RECIPES, prepare, verify_output


class FreeBSDGuardianTests(unittest.TestCase):
    def test_legacy_guardian_link_blocks_verify_and_apply_reuses_its_verified_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "artifact"
            output.mkdir()
            binary = output / "lklfuse"
            binary.write_bytes(b"approved native executable")
            target = root / "guardian"
            target.symlink_to(binary)
            inputs = {"files": {}}
            proof = {"fingerprint": "recipe", "inputs": inputs}
            atomic_json(output / "lab-inputs.json", proof)
            installed = {"manifest": str(output / ".installation.json"), "path": str(target)}
            identity = SimpleNamespace(system="FreeBSD")
            lock = {"operation": "owned"}
            change = {"observed": {"changed": True}}

            def migrate(*args, **kwargs):
                target.unlink()
                target.write_bytes(binary.read_bytes())
                return change

            with patch("lurker_lab.environment.freebsd_guardian.observe_installation", return_value=installed), \
                 patch("lurker_lab.environment.freebsd_guardian.marker", return_value=True), \
                 patch("lurker_lab.environment.freebsd_guardian.fingerprint", return_value=("recipe", inputs)), \
                 patch("lurker_lab.environment.freebsd_guardian.command") as build, \
                 patch("lurker_lab.environment.freebsd_guardian.install", side_effect=migrate) as install:
                args = (None, identity, {"cache_root": str(root)}, root, {}, {}, {}, lock, root)
                changes, capability, _ = prepare(*args, apply=False, expected=proof)
                self.assertEqual((changes, capability["status"]), ([], "blocked"))
                install.assert_not_called()
                changes, capability, _ = prepare(*args, apply=True)
                self.assertEqual((changes, capability["status"]), ([change], "ready"))
                install.assert_called_once_with("freebsd-guardian", "lklfuse", output, lock, identity, root, retained=True)
                changes, capability, _ = prepare(*args, apply=True)
                self.assertEqual((changes, capability["status"]), ([], "ready"))
                build.assert_not_called()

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
            checkout = Path(__file__).resolve().parents[3]
            recipe = script_input(checkout, BUILDER)
            _, inputs = fingerprint(checkout, [recipe, *RECIPES], {})
            self.assertEqual(set(inputs["files"]), {recipe, *RECIPES})
            builder = runpy.run_path(str(checkout / recipe))
            source = builder["guardian_inputs"]()
            manifest = PINS | {"guardian_inputs": source, "binary_sha256": sha256_file(root / "lklfuse")}
            atomic_json(root / "host-tool.json", manifest)
            with patch("lurker_lab.environment.freebsd_guardian.marker", return_value=True):
                verify_output(root, {"inputs": inputs}, {})
                altered = source | {next(iter(source)): "0" * 64}
                atomic_json(root / "host-tool.json", manifest | {"guardian_inputs": altered})
                with self.assertRaisesRegex(ValueError, "differs from the verified recipe"):
                    verify_output(root, {"inputs": inputs}, {})
                atomic_json(root / "host-tool.json", manifest | {"guardian_inputs": {}})
                with self.assertRaisesRegex(ValueError, "header input"):
                    verify_output(root, {"inputs": inputs}, {})
                atomic_json(root / "host-tool.json", manifest | {"guardian_protocol": "freebsd-lkl-guardian-4"})
                with self.assertRaisesRegex(ValueError, "approved"):
                    verify_output(root, {"inputs": inputs}, {})
                atomic_json(root / "host-tool.json", manifest)
                (root / "lklfuse").write_bytes(b"changed binary")
                with self.assertRaisesRegex(ValueError, "administrator"):
                    verify_output(root, {"inputs": inputs}, {})


if __name__ == "__main__":
    unittest.main()
