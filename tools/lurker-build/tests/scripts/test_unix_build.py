"""Build orchestration contracts; no compiler or encryption backend executes."""
import argparse
import importlib.util
import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
import tempfile
from lurker_build.common.scratch import scratch_root
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[2] / "src/packaging/build-unix.py"
spec = importlib.util.spec_from_file_location("unix_builder", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class UnixBuild(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="lurker-build-plan-", dir=scratch_root())
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.module = builder.stager()
        self.args = argparse.Namespace(source_commit="a" * 40, source_manifest=None,
                                       output=self.root / "package", jobs=2, cli_only=False,
                                       java_home=self.root / "jdk", maven="mvn",
                                       native_keys={"veracrypt": "vc", "folders": "folders", "cryptomator": "java"})

    def recipe(self, system, selected, artifacts=None):
        with mock.patch.dict(builder.os.environ, {}, clear=True):
            return builder.recipe(self.args, system, selected, artifacts or {}, self.root / "cache",
                                  self.root / "work", self.module)

    def test_default_package_builds_both_products_and_records_exact_commit(self):
        stages = dict(self.recipe("NetBSD", {"cgd"}))
        self.assertEqual(stages["rust-build"][2:4], ["--manifest-path", "lurker/Cargo.toml"])
        self.assertIn("lurker-desktop", stages["rust-build"])
        self.assertIn("--locked", stages["rust-build"])
        self.assertIn("--message-format=json-render-diagnostics", stages["rust-build"])
        self.assertIn(str(self.root / "work/rust-build.log"), stages["rust-provenance"])
        self.assertIn("--desktop", stages["rust-provenance"])
        self.assertIn("--desktop", stages["package"])
        for name in ("rust-provenance", "package"):
            command = stages[name]
            self.assertEqual(command[command.index("--source-commit") + 1], "a" * 40)
        self.assertFalse(any(name.startswith("build-") for name in stages))

    def test_netbsd_stages_private_providers_even_with_cached_cryfs(self):
        stages = dict(self.recipe("NetBSD", {"cgd", "cryfs"}, {"cryfs": "/cached"}))
        build, package = stages["netbsd-providers"], stages["package"]
        self.assertIn("--private", build)
        self.assertEqual(build[build.index("--output") + 1], package[package.index("--netbsd-fuse") + 1])
        self.assertNotIn("netbsd-providers", dict(self.recipe("FreeBSD", {"geli"})))

    def test_linux_default_veracrypt_includes_userspace_and_creator(self):
        stages = dict(self.recipe("Linux", {"luks", "luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"}))
        self.assertIn("--crypto-only", stages["build-veracrypt-userspace"])
        self.assertIn("userspace-provenance", stages)
        export = stages["linux-filesystem"]
        self.assertEqual(export[export.index("--release-sources") + 1],
                         stages["package"][stages["package"].index("--filesystem-sources") + 1])
        self.assertIn("build-gocryptfs", stages)
        self.assertIn("build-cryfs", stages)
        self.assertIn("build-cryptomator", stages)
        self.assertTrue(any(value.startswith("veracrypt-userspace=") for value in stages["package"]))

    def test_dragonfly_veracrypt_uses_only_the_system_backend(self):
        stages = dict(self.recipe("DragonFly", {"luks1", "veracrypt"}))
        self.assertFalse(any(name.startswith("build-veracrypt") for name in stages))
        self.assertFalse(any(value.startswith("veracrypt-") for value in stages["package"]))
        self.assertIn("tcplay", self.module.TOOLS["DragonFly"]["veracrypt"])

    def test_bsd_uses_native_engine_without_linux_builds(self):
        stages = dict(self.recipe("FreeBSD", {"veracrypt", "gocryptfs", "geli", "pefs"}))
        self.assertIn("build-veracrypt-bsd", stages)
        self.assertNotIn("build-veracrypt-userspace", stages)
        self.assertNotIn("build-cryptomator", stages)

    def test_freebsd_cryptomator_build_uses_native_source_cache_and_reuses_supplied_image(self):
        stages = dict(self.recipe("FreeBSD", {"cryptomator"}))
        command = stages["build-cryptomator"]
        self.assertEqual(command[command.index("--source-cache") + 1],
                         str(self.root / "cache/cryptomator-java/sources"))
        self.assertNotIn("--source-cache", dict(self.recipe("Linux", {"cryptomator"}))["build-cryptomator"])
        image = self.root / "native-image"
        image.mkdir()
        stages = dict(self.recipe("FreeBSD", {"cryptomator"}, {"cryptomator": str(image)}))
        self.assertNotIn("build-cryptomator", stages)
        self.assertIn("cryptomator=" + str(image), stages["package"])

    def test_supplied_artifacts_are_verified_by_stager_without_rebuild(self):
        artifact = self.root / "supplied"
        artifact.mkdir()
        supplied = builder.supplied_artifacts(["veracrypt-userspace=" + str(artifact)], {"veracrypt"}, "Linux", self.module)
        stages = dict(self.recipe("Linux", {"veracrypt"}, supplied))
        self.assertNotIn("build-veracrypt-userspace", stages)
        self.assertNotIn("userspace-provenance", stages)
        self.assertIn("veracrypt-userspace=" + str(artifact), stages["package"])

    def test_artifact_alias_and_conflicting_creators_are_rejected(self):
        actual = self.root / "actual"
        actual.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(actual, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "real directory"):
            builder.supplied_artifacts(["gocryptfs=" + str(alias)], {"gocryptfs"}, "Linux", self.module)
        with self.assertRaisesRegex(ValueError, "already includes"):
            builder.supplied_artifacts(["veracrypt-create=" + str(actual), "veracrypt-userspace=" + str(actual)],
                                       {"veracrypt"}, "Linux", self.module)
        with self.assertRaisesRegex(ValueError, "native OS"):
            builder.supplied_artifacts(["veracrypt-bsd=" + str(actual)], {"veracrypt"}, "Linux", self.module)

    def test_missing_java_blocks_before_any_build(self):
        self.args.java_home = None
        with self.assertRaisesRegex(ValueError, "java-home"):
            self.recipe("Linux", {"cryptomator"})

    def test_deployed_source_manifest_is_propagated(self):
        self.args.source_manifest = self.root / "source-manifest.json"
        stages = dict(self.recipe("OpenBSD", {"softraid"}))
        for name in ("rust-provenance", "package"):
            self.assertIn(str(self.args.source_manifest), stages[name])

    def test_manifest_snapshot_rejects_untracked_cargo_configuration(self):
        source = mock.Mock(root=self.root, manifest={"files": {"lurker/Cargo.toml": {}}})
        (self.root / "lurker").mkdir()
        (self.root / "lurker/Cargo.toml").write_text("reviewed manifest")
        builder.verify_immutable_source(source)
        (self.root / ".cargo").mkdir()
        (self.root / ".cargo/config.toml").write_text("untracked build override")
        with self.assertRaisesRegex(ValueError, "unexpected/missing inputs"):
            builder.verify_immutable_source(source)

    def test_native_cache_distinguishes_go_cross_targets(self):
        source = mock.Mock(manifest={"files": {}}, commit="a" * 40)
        version = mock.Mock(returncode=0, stdout="same compiler version", stderr="")
        with mock.patch.object(builder.subprocess, "run", return_value=version):
            with mock.patch.dict(builder.os.environ, {"GOOS": "linux", "GOARCH": "amd64"}, clear=True):
                linux = builder.native_key(source, "Linux", [])
            with mock.patch.dict(builder.os.environ, {"GOOS": "freebsd", "GOARCH": "amd64"}, clear=True):
                freebsd = builder.native_key(source, "Linux", [])
        self.assertNotEqual(linux, freebsd)

    def test_imported_linux_native_recipes_invalidate_cached_payload(self):
        files = {"tools/lurker-build/src/backends/build-linux-userspace.py": b"builder",
                 "tools/lurker-build/src/lurker_build/common/linux_sources.py": b"source pins",
                 "tools/lurker-build/src/backends/linux_wx.py": b"wx pins/flags",
                 "tools/lurker-build/src/backends/linux_private_elf.py": b"ELF closure rules",
                 "tools/lurker-build/src/backends/build-bsd-backends.py": b"BSD builder"}
        source = mock.Mock(manifest={"files": {name: {} for name in files}}, commit="a" * 40)
        source.read.side_effect = lambda name: files[name]
        version = mock.Mock(returncode=0, stdout="same compiler", stderr="")
        with mock.patch.object(builder.subprocess, "run", return_value=version):
            baseline = builder.native_key(source, "Linux", builder.veracrypt_inputs("Linux"))
            bsd = builder.native_key(source, "FreeBSD", builder.veracrypt_inputs("FreeBSD"))
            for name in ("tools/lurker-build/src/lurker_build/common/linux_sources.py", "tools/lurker-build/src/backends/linux_wx.py", "tools/lurker-build/src/backends/linux_private_elf.py"):
                original = files[name]
                files[name] += b" changed"
                self.assertNotEqual(baseline, builder.native_key(source, "Linux", builder.veracrypt_inputs("Linux")))
                self.assertEqual(bsd, builder.native_key(source, "FreeBSD", builder.veracrypt_inputs("FreeBSD")))
                files[name] = original

    def test_cached_userspace_helpers_are_checked_before_rebinding(self):
        directory = self.root / "native"
        directory.mkdir()
        helper = directory / "lurker-veracrypt"
        helper.write_bytes(b"original compiled helper")
        manifest = {"schema": 1, "backend": "veracrypt-userspace", "os": platform.system(),
                    "architecture": platform.machine(), "files": {"lurker-veracrypt": {"sha256": hashlib.sha256(helper.read_bytes()).hexdigest()}}}
        (directory / "userspace-crypto-source.json").write_text(json.dumps({"contract": "private-crypto-external-filesystem", "protocol": "lurker-userspace-4"}))
        manifest["files"]["userspace-crypto-source.json"] = {"sha256": hashlib.sha256((directory / "userspace-crypto-source.json").read_bytes()).hexdigest()}
        (directory / "artifact-manifest.json").write_text(json.dumps(manifest))
        builder.verify_userspace_cache(directory, self.module)
        helper.write_bytes(b"corrupt cached helper")
        with self.assertRaisesRegex(ValueError, "checksum"):
            builder.verify_userspace_cache(directory, self.module)

    def test_cached_userspace_verification_precedes_rust_build(self):
        directory = self.root / "cache/veracrypt-vc/output"
        directory.mkdir(parents=True)
        (directory / "userspace-crypto-source.json").write_text("{}")
        stages = self.recipe("Linux", {"veracrypt"})
        names = [name for name, _ in stages]
        for step in ("userspace-cache-verification", "linux-filesystem"):
            self.assertLess(names.index(step), names.index("rust-build"))
        self.assertFalse(any(name == "build-veracrypt-userspace" for name, _ in stages))

    def test_live_progress_identifies_the_compiler_log(self):
        work = self.root / "work"
        work.mkdir()
        progress = self.root / "progress.json"
        stages = [(name, command) for name, command in self.recipe("Linux", {"cryfs"})
                  if name in ("rust-build", "build-cryfs")]
        observed = []

        def wait(timeout):
            observed.append(json.loads(progress.read_text()))
            return 0

        with mock.patch.dict(os.environ, LURKER_BUILD_PROGRESS=str(progress)), mock.patch.object(
                builder.subprocess, "Popen", return_value=mock.Mock(wait=wait)):
            builder.execute(stages, work, 60, self.args.source_commit)
        self.assertEqual(observed, [
            dict(stage="b04", command="rust-build", log=str(work / "rust-build.log"),
                 detail="Build · rust build · 0/2 steps complete", current=0, total=2),
            dict(stage="b04", command="build-cryfs", log=str(work / "build-cryfs.log"),
                 detail="Build · build cryfs · 1/2 steps complete", current=1, total=2),
        ])

    def test_managed_folder_diagnostics_reach_the_current_stage_without_reading_the_cache(self):
        code = """
import importlib.util, sys
sys.argv = sys.argv[1:]
spec = importlib.util.spec_from_file_location("folder", sys.argv[0])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
def source(name, cache, log):
    module.run([sys.executable, "-c", "print('compiler diagnostic')"], cache, log)
    raise RuntimeError("fixture stopped")
module.source = source
raise SystemExit(module.main())
"""
        for target in ("cryfs", "gocryptfs"):
            with self.subTest(target=target):
                name = "build-" + target
                command = dict(self.recipe("Linux", {target}))[name]
                cache = Path(command[command.index("--cache") + 1])
                cache.mkdir(parents=True, exist_ok=True)
                old = cache / (target + ".log")
                old.write_text("unrelated run")
                work = self.root / target
                work.mkdir()
                progress = self.root / "progress.json"
                with mock.patch.dict(os.environ, LURKER_BUILD_PROGRESS=str(progress)):
                    result = builder.execute([(name, [sys.executable, "-B", "-c", code, *command[1:]])],
                                             work, 20, self.args.source_commit)
                self.assertEqual(result["status"], "failed")
                log = work / (name + ".log")
                self.assertEqual(json.loads(progress.read_text())["log"], str(log))
                self.assertIn("\ncompiler diagnostic\n", log.read_text())
                self.assertIn("fixture stopped", log.read_text())
                self.assertNotIn("unrelated run", log.read_text())
                self.assertEqual(old.read_text(), "unrelated run")
                self.assertEqual(result["stages"][0]["log_sha256"], hashlib.sha256(log.read_bytes()).hexdigest())

    def test_failed_stage_stops_and_retains_source_identity(self):
        work = self.root / "work"
        work.mkdir()
        child = mock.Mock()
        child.wait.return_value = 7
        with mock.patch.object(builder.subprocess, "Popen", return_value=child) as launch:
            result = builder.execute([("compile", ["compiler"]), ("package", ["stager"])], work, 60, "b" * 40)
        self.assertEqual(launch.call_count, 1)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["source_commit"], "b" * 40)
        self.assertTrue((work / "result.json").is_file())
        self.assertFalse((work / "result.json.tmp").exists())

    def test_missing_executable_records_terminal_failure(self):
        work = self.root / "missing-tool"
        work.mkdir()
        with mock.patch.object(builder.subprocess, "Popen", side_effect=FileNotFoundError("missing compiler")):
            result = builder.execute([("compile", ["missing-compiler"])], work, 1, "a" * 40)
        self.assertEqual("failed", result["status"])
        self.assertEqual(127, result["stages"][0]["exit_code"])
        self.assertEqual("failed", json.loads((work / "result.json").read_text())["status"])

    def test_disk_floor_prevents_launch_and_preserves_a_result(self):
        work = self.root / "disk-floor"
        work.mkdir()
        with mock.patch.object(builder.shutil, "disk_usage", return_value=mock.Mock(free=0)), mock.patch.object(builder.subprocess, "Popen") as launch:
            result = builder.execute([("compile", ["compiler"])], work, 1, "a" * 40, minimum_free_bytes=1)
        launch.assert_not_called()
        self.assertEqual("resource-stop", result["stages"][0]["status"])
        self.assertTrue((work / "result.json").is_file())

    def test_real_timeout_terminates_only_the_spawned_build_group(self):
        work = self.root / "timeout"
        work.mkdir()
        result = builder.execute([("compile", [sys.executable, "-c", "import time;time.sleep(60)"])], work, 0.05, "a" * 40)
        self.assertEqual("timeout", result["stages"][0]["status"])
        self.assertEqual(124, result["stages"][0]["exit_code"])

    def test_interrupt_terminates_owned_child_and_records_cancelled(self):
        work = self.root / "interrupted"
        work.mkdir()
        child = mock.Mock(pid=987654321, returncode=None)
        child.wait.side_effect = [KeyboardInterrupt(), 0]
        with mock.patch.object(builder.subprocess, "Popen", return_value=child), mock.patch.object(builder.os, "killpg") as kill:
            result = builder.execute([("compile", ["compiler"])], work, 1, "a" * 40)
        self.assertEqual(kill.call_args_list, [mock.call(child.pid, builder.signal.SIGTERM),
                                               mock.call(child.pid, builder.signal.SIGCONT),
                                               mock.call(child.pid, builder.signal.SIGKILL)])
        child.wait.assert_called_with(timeout=2)
        self.assertEqual("cancelled", result["status"])
        self.assertEqual(130, result["stages"][0]["exit_code"])

    def test_prerequisites_report_missing_tools_before_expensive_builds(self):
        stages = self.recipe("Linux", {"veracrypt", "cryfs"})
        with mock.patch.object(builder.shutil, "which", return_value=None):
            with self.assertRaisesRegex(ValueError, "missing build prerequisites.*cmake.*pkg-config"):
                builder.prerequisites(stages, self.args, "Linux")

    def test_native_only_build_does_not_require_java_or_cxx(self):
        needed = []
        with mock.patch.object(builder.shutil, "which", side_effect=lambda name: needed.append(name) or "/bin/tool"):
            builder.prerequisites(self.recipe("NetBSD", {"cgd"}), self.args, "NetBSD")
        self.assertNotIn("mvn", needed)
        self.assertNotIn("c++", needed)

    def test_cryfs_only_requires_uv_when_the_builder_uses_conan(self):
        for system in ("FreeBSD", "DragonFly", "NetBSD", "OpenBSD", "Linux"):
            with self.subTest(system=system):
                needed = []
                with mock.patch.object(builder.shutil, "which", side_effect=lambda name: needed.append(name) or "/bin/tool"):
                    builder.prerequisites([("build-cryfs", [])], self.args, system)
                self.assertIn("cmake", needed)
                self.assertIn("pkg-config", needed)
                self.assertEqual("uv" in needed, system == "Linux")


if __name__ == "__main__":
    unittest.main()
