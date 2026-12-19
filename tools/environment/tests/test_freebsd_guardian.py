from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import URLError

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.environment.build_inputs import fingerprint, script_input
from lurker_lab.environment.freebsd_guardian import BUILDER, RECIPES, ROLE, prepare, release_inputs, stage_archive, verify_output


CHECKOUT = Path(__file__).resolve().parents[3]


class FreeBSDGuardianTests(unittest.TestCase):
    def test_distfile_and_upstream_fallback_share_the_selected_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = release_inputs(CHECKOUT)
            archive = root / "archive"
            archive.write_bytes(b"verified archive")
            with patch("lurker_lab.environment.freebsd_guardian.fetch_pinned",
                       side_effect=[URLError("unavailable"), archive]) as fetch:
                stage_archive(root / "cache", root, release)
            mirror, upstream = [call.args[0] for call in fetch.call_args_list]
            self.assertTrue(mirror.pop("url").startswith("https://pkg.freebsd.org/ports-distfiles/"))
            self.assertTrue(upstream.pop("url").endswith("/" + release["source_revision"]))
            self.assertEqual(mirror, upstream)
            self.assertEqual(mirror["sha256"], release["source_sha256"])
            self.assertEqual(mirror["bytes"], release["source_bytes"])
            self.assertTrue((root / "downloads/linux.tar.gz").samefile(archive))

    def test_archive_digest_errors_do_not_fall_back(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("lurker_lab.environment.freebsd_guardian.fetch_pinned", side_effect=ValueError("digest")) as fetch:
                with self.assertRaisesRegex(ValueError, "digest"):
                    stage_archive(root / "cache", root, release_inputs(CHECKOUT))
                fetch.assert_called_once()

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
                args = (None, identity, {"cache_root": str(root)}, CHECKOUT, {}, {}, {}, lock, root)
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
                 patch("lurker_lab.environment.freebsd_guardian.stage_archive"), \
                 patch("lurker_lab.environment.freebsd_guardian.shutil.disk_usage", return_value=SimpleNamespace(free=20 * 1024**3)), \
                 patch("lurker_lab.environment.freebsd_guardian.observe_installation", side_effect=[None, {"path": "installed"}]), \
                 patch("lurker_lab.environment.freebsd_guardian.verify_output"), \
                 patch("lurker_lab.environment.freebsd_guardian.marker", return_value=True), \
                 patch("lurker_lab.environment.freebsd_guardian.command", side_effect=complete), \
                 patch("lurker_lab.environment.freebsd_guardian.install", return_value={"observed": {"changed": False}}):
                changes, capability, _ = prepare(
                    SimpleNamespace(tools={"python": "python3"}), SimpleNamespace(system="FreeBSD"),
                    {"cache_root": str(root)}, CHECKOUT, {"commit": "original"}, {}, {},
                    {"operation": operation}, root, apply=True)
            proof = read_json(output / "lab-inputs.json")
            self.assertEqual(proof["build"]["source"]["source"]["commit"], "original")
            self.assertNotIn("build", proof["build"]["source"])
            self.assertEqual(proof["kernel"]["object_sha256"], "object")
            self.assertTrue((kernel / "kernel-inputs.json").is_file())
            self.assertFalse((output.parents[1] / "work" / operation).exists())
            self.assertEqual(capability["status"], "ready")
            self.assertEqual(changes, [])

    def test_source_and_binary_mismatches_stop_before_administrator_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lklfuse").write_bytes(b"native ELF fixture")
            (root / "COPYING").write_bytes(b"license")
            recipe = script_input(CHECKOUT, BUILDER)
            release = release_inputs(CHECKOUT)
            downloads = root / "downloads"
            (downloads / "files").mkdir(parents=True)
            (downloads / "linux.tar.gz").write_bytes(b"upstream source")
            release["source_sha256"] = sha256_file(downloads / "linux.tar.gz")
            for patch_input in release["port_patches"]:
                path = downloads / patch_input[0]
                path.write_text(path.name)
                patch_input[1] = sha256_file(path)
            _, inputs = fingerprint(CHECKOUT, [recipe, *RECIPES], {ROLE: release})
            self.assertEqual(set(inputs["files"]), {recipe, *RECIPES})
            builder = runpy.run_path(str(CHECKOUT / recipe))
            source = builder["guardian_inputs"]()
            manifest = builder["source_identity"](True) | release | {
                "binary_sha256": sha256_file(root / "lklfuse"), "copying_sha256": sha256_file(root / "COPYING")}
            manifest["sources"] = builder["stage_sources"](root, downloads, manifest)
            bundled = runpy.run_path(str(root / "sources/build-freebsd-lkl.py"))
            self.assertEqual(bundled["source_identity"](True), builder["source_identity"](True))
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
                atomic_json(root / "host-tool.json", manifest | {"port_patches": release["port_patches"][::-1]})
                with self.assertRaisesRegex(ValueError, "approved"):
                    verify_output(root, {"inputs": inputs}, {})
                atomic_json(root / "host-tool.json", manifest)
                (root / "lklfuse").write_bytes(b"changed binary")
                with self.assertRaisesRegex(ValueError, "administrator"):
                    verify_output(root, {"inputs": inputs}, {})
                (root / "sources/linux.tar.gz").write_bytes(b"other archive")
                with self.assertRaisesRegex(ValueError, "release sources"):
                    verify_output(root, {"inputs": inputs}, {})


if __name__ == "__main__":
    unittest.main()
