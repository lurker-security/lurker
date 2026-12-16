"""Host-independent runner tests: no real mount, crypto operation or SSH."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
SITE = ROOT / "tools/common/examples/site.toml"


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load("remote_runner", "tools/standalone/remote/runner.py")
coordinator = load("remote_coordinator", "tools/standalone/remote/remote-test.py")


class RemoteRunnerTests(unittest.TestCase):
    def test_exact_tree_verification_detects_mutation_and_extra_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "test").write_text("original")
            manifest = {"files": {"test": {"sha256": runner.digest(root / "test")}}}
            runner.verify_source(root, manifest)
            (root / "extra").write_text("unexpected")
            with self.assertRaisesRegex(ValueError, "unexpected"):
                runner.verify_source(root, manifest)
            (root / "extra").unlink()
            (root / "test").write_text("changed")
            with self.assertRaisesRegex(ValueError, "differs"):
                runner.verify_source(root, manifest)

    def test_refreshes_archive_mtime_without_changing_source_content_or_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            archived = source / "lib.rs"
            archived.write_text("pub fn from_this_revision() {}")
            alias = source / "alias.rs"
            alias.symlink_to("lib.rs")
            os.utime(archived, (1, 1))
            os.utime(alias, (1, 1), follow_symlinks=False)
            manifest = {"files": {"lib.rs": {"sha256": runner.digest(archived)},
                                  "alias.rs": {"symlink": "lib.rs"}}}

            runner.refresh_source_mtimes(source, manifest)

            self.assertGreater(archived.stat().st_mtime, 1)
            self.assertEqual(1, alias.lstat().st_mtime)
            runner.verify_source(source, manifest)

    def test_timeout_kills_only_launched_process_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = {"name": "timeout-test", "timeout": 0.1,
                     "commands": [[sys.executable, "-c", "import time;time.sleep(60)"]]}
            result = runner.execute(stage, root, root, os.environ.copy())
            self.assertEqual("timeout", result["status"])
            self.assertNotEqual(0, result["exit_code"])
            self.assertLess(result["duration_seconds"], 8)

    def test_counts_and_bounded_failure_excerpt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = "print('x'*20000);print('test result: FAILED. 2 passed; 1 failed; 3 ignored;');raise SystemExit(7)"
            result = runner.execute({"name": "rust-tests", "commands": [[sys.executable, "-c", code]]}, root, root, os.environ.copy())
            self.assertEqual("failed", result["status"])
            self.assertEqual(7, result["exit_code"])
            self.assertEqual({"passed": 2, "failed": 1, "skipped": 3}, result["test_counts"])
            self.assertLessEqual(len(result["diagnostic"].encode()), 8192)
            self.assertIn("1 failed", result["diagnostic"])

    def test_storage_timeout_and_cancel_retain_live_child_without_signals(self):
        for cancel in (False, True):
            with self.subTest(cancel=cancel), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                release = root / "release"
                if cancel:
                    (root / "cancel").touch()
                code = "from pathlib import Path;import time\np=Path('release')\nfor _ in range(1000):\n if p.exists():break\n time.sleep(.01)\n"
                stage = {"name": "storage", "timeout": 0.1, "preserve_on_timeout": True,
                         "commands": [[sys.executable, "-c", code], ["must-not-run"]]}
                children = []
                original_popen = subprocess.Popen

                def launch(*args, **kwargs):
                    child = original_popen(*args, **kwargs)
                    if kwargs.get("start_new_session"):
                        children.append(child)
                    return child

                try:
                    with mock.patch.object(runner.subprocess, "Popen", side_effect=launch), \
                         mock.patch.object(runner.os, "killpg") as kill:
                        result = runner.execute(stage, root, root, os.environ.copy())
                    self.assertEqual("cancelled" if cancel else "timeout", result["status"])
                    self.assertIsNone(result["exit_code"])
                    self.assertFalse(result["termination_attempted"])
                    self.assertEqual(result["retained_process"]["pid"], children[0].pid)
                    self.assertTrue(result["retained_process"]["signature"])
                    self.assertIsNone(children[0].poll())
                    self.assertEqual(1, len(children))
                    self.assertTrue(result["log_hash_is_snapshot"])
                    kill.assert_not_called()
                finally:
                    release.touch()
                    for child in children:
                        self.assertEqual(0, child.wait(timeout=5))

    def test_retained_storage_operation_keeps_host_lock_and_stops_job(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            job = root / "runs/job"
            source = job / "source"
            source.mkdir(parents=True)
            (root / "cache").mkdir()
            spec = {"job_id": "job", "run_id": "run", "commit": "a" * 40,
                    "host": {"os": runner.platform.system(), "arch": runner.platform.machine()},
                    "suite": "storage", "minimum_free_bytes": 1,
                    "stages": [{"name": "storage", "commands": [["owned-storage"]]},
                               {"name": "dependent", "commands": [["must-not-run"]]}]}
            (job / "spec.json").write_text(json.dumps(spec))
            (job / "source-manifest.json").write_text(json.dumps({"files": {}}))
            retained = {"name": "storage", "status": "timeout", "exit_code": None,
                        "retained_process": {"pid": 12345, "signature": "owned fixture"}}
            with mock.patch.object(runner, "selected_environment", return_value=(os.environ.copy(), {}, root / "cache")), \
                 mock.patch.object(runner, "execute", return_value=retained) as execute:
                self.assertEqual(1, runner.run_job(job))
            execute.assert_called_once()
            result = json.loads((job / "result.json").read_text())
            self.assertEqual("failed", result["status"])
            self.assertEqual("storage", result["failing_stage"])
            self.assertEqual(json.loads((root / "active-job/owner.json").read_text())["job"], str(job))

    def test_termination_waits_are_bounded_if_native_child_cannot_exit(self):
        process = mock.Mock(pid=12345)
        process.poll.return_value = None
        process.wait.side_effect = subprocess.TimeoutExpired("owned fixture", 5)
        with mock.patch.object(runner.os, "killpg") as kill:
            runner.terminate_group(process)
        self.assertEqual(process.wait.call_args_list, [mock.call(timeout=5), mock.call(timeout=5)])
        self.assertEqual(kill.call_count, 2)

    def test_required_block_stops_dependent_commands_and_prevents_restart(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            job = root / "runs" / "job"
            source = job / "source"
            source.mkdir(parents=True)
            spec = {"job_id": "job", "run_id": "run", "commit": "a" * 40,
                    "host": {"os": runner.platform.system(), "arch": runner.platform.machine()}, "suite": "native",
                    "minimum_free_bytes": 1, "stages": [
                        {"name": "backend-build", "blocked": "required backend not built"},
                        {"name": "native-tests", "commands": [["must-not-run"]]}]}
            (job / "spec.json").write_text(json.dumps(spec))
            (job / "source-manifest.json").write_text(json.dumps({"files": {}}))
            (root / "cache").mkdir()
            with mock.patch.object(runner, "selected_environment", return_value=(os.environ.copy(), {}, root / "cache")):
                self.assertEqual(1, runner.run_job(job))
            result = json.loads((job / "result.json").read_text())
            self.assertEqual("blocked", result["status"])
            self.assertEqual("backend-build", result["failing_stage"])
            self.assertFalse(any(s["name"] == "native-tests" for s in result["stages"]))
            self.assertEqual(2, runner.run_job(job))
            self.assertFalse((root / "active-job").exists())

    def test_cancel_is_cooperative_and_does_not_use_stored_pid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "cancel").touch()
            result = runner.execute({"name": "cancel-test", "timeout": 10,
                                     "commands": [[sys.executable, "-c", "import time;time.sleep(60)"]]},
                                    root, root, os.environ.copy())
            self.assertEqual("cancelled", result["status"])

    def test_invalid_stage_names_and_shell_commands_are_rejected(self):
        for stage in [{"name": "../escape", "commands": [["true"]]},
                      {"name": "test", "commands": ["sh -c bad"]},
                      {"name": "test", "skip": "no", "blocked": "yes"}]:
            with self.assertRaises(ValueError):
                coordinator.validate_spec({"stages": [stage]})
        with self.assertRaisesRegex(ValueError, "preserve_on_timeout"):
            coordinator.validate_spec({"stages": [{"name": "storage", "commands": [["true"]],
                                                   "preserve_on_timeout": "true"}]})

    def test_missing_runner_is_incomplete_not_running_or_passed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "launcher.json").write_text(json.dumps({"pid": 99999999, "signature": "old process"}))
            (root / "result.json").write_text(json.dumps({"status": "running"}))
            result = subprocess.run([sys.executable, "-c", coordinator.INSPECT, str(root)],
                                    capture_output=True, text=True, check=True)
            state = json.loads(result.stdout)
            self.assertEqual("incomplete", state["status"])
            self.assertTrue(state["runner_terminal"])

    def test_artifact_cannot_escape_target(self):
        for artifact in ("/etc/passwd", "../../private-key"):
            with self.assertRaisesRegex(ValueError, "artifact"):
                coordinator.validate_spec({"stages": [], "artifacts": [artifact]})

    def test_cancelled_queued_job_is_never_deployed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            job = {"job_id": "run-host", "host": {"ssh": "unused"}, "status": "queued"}
            manifest = {"run_id": "run", "commit": "a" * 40, "concurrency": 1, "jobs": [job], "options": {}}
            (root / "source.tar").write_bytes(b"")
            (root / "source-manifest.json").write_text("{}")
            (root / "run-host.cancel").touch()
            with mock.patch.object(coordinator, "read_run", return_value=(root, manifest)), mock.patch.object(coordinator, "deploy") as deploy:
                self.assertEqual(0, coordinator.dispatch(type("Args", (), {"run_id": "run"})()))
                deploy.assert_not_called()
            self.assertEqual("cancelled", job["status"])

    def test_large_source_manifest_does_not_enter_ssh_arguments(self):
        host = {"ssh": "unused", "python": sys.executable, "build_jobs": 7}
        args = type("Args", (), {"suite": "core", "minimum_free_mib": 1,
                                "minimum_cache_free_mib": 1, "build_jobs": None,
                                "cache_root": None})()
        manifest = {"files": {("long-source-path-" + str(i)): {"sha256": "a" * 64}
                              for i in range(3000)}}
        self.assertGreater(len(json.dumps(manifest)), 131072)
        archive = b"archive bytes\x00\xff\n"
        with mock.patch.object(coordinator, "resolve_python", return_value=host), \
             mock.patch.object(coordinator, "ssh", return_value=b'{"job":"owned-job","pid":123}') as ssh:
            result = coordinator.deploy(host, "job", "run", "b" * 40, args,
                                        archive, manifest, None)
        self.assertEqual("launched", result["status"])
        self.assertEqual((host, coordinator.DEPLOY), ssh.call_args.args)
        metadata, actual_archive = ssh.call_args.kwargs["data"].split(b"\n", 1)
        self.assertEqual(manifest, json.loads(metadata)["source_manifest"])
        self.assertEqual(7, json.loads(metadata)["spec"]["build_jobs"])
        self.assertEqual(archive, actual_archive)

    def test_compiler_cache_follows_site_root_outside_temporary_job_disk(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            home = root / "home"
            home.mkdir()
            job = root / "temporary-jobs/runs/job"
            job.mkdir(parents=True)
            (job / "source-manifest.json").write_text(json.dumps({"files": {}}))
            host = {"id": "openbsd", "tools": {}, "cache_root": "~/custom/remote-test"}
            spec = {"host": host, "stages": [], "commit": "a" * 40, "minimum_cache_free_bytes": 1}
            output = type("Process", (), {"returncode": 0, "stdout": "version", "stderr": ""})()
            with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                 mock.patch.object(runner.shutil, "which", side_effect=lambda name, path: "/usr/local/bin/" + name) as which, \
                 mock.patch.object(runner.subprocess, "run", return_value=output):
                env, _, cache = runner.selected_environment(spec, job)
            self.assertNotIn(".cargo", which.call_args.kwargs["path"])
            self.assertTrue(cache.is_relative_to(home / "custom/remote-test"))
            self.assertFalse(cache.is_relative_to(job.parents[1]))
            self.assertEqual(str(cache / "target"), env["CARGO_TARGET_DIR"])

    def test_configured_rust_tools_use_the_exact_site_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary_root = root / "managed-shims"
            binary_root.mkdir()
            for name in ("cargo", "rustc"):
                path = binary_root / name
                path.write_text("fixture; never executed")
                path.chmod(0o755)
            job = root / "jobs/run"
            job.mkdir(parents=True)
            (job / "source-manifest.json").write_text(json.dumps({"files": {}}))
            tools = {name: str(binary_root / name) for name in ("cargo", "rustc")}
            host = {"id": "macos", "tools": tools, "cache_root": str(root / "site/remote-test")}
            spec = {"host": host, "stages": [],
                    "commit": "a" * 40, "cache_root": str(root / "cache"), "minimum_cache_free_bytes": 1}
            output = type("Process", (), {"returncode": 0, "stdout": "version", "stderr": ""})()
            with mock.patch.object(runner.subprocess, "run", return_value=output):
                env, versions, _ = runner.selected_environment(spec, job)
            self.assertEqual(str(binary_root), env["PATH"].split(os.pathsep)[0])
            self.assertEqual(str(binary_root / "cargo"), versions["cargo"]["path"])
            self.assertEqual(tools["rustc"], env["RUSTC"])
            tools["rustc"] = str(root / "missing")
            with self.assertRaisesRegex(ValueError, "rustc unavailable"):
                runner.selected_environment(spec, job)

    def test_uv_python_resolution_is_offline_and_never_falls_back(self):
        host, = coordinator.selected_hosts(coordinator.load_site(SITE), "macos")
        path = "/Users/qa/.local/share/uv/python/current/bin/python3.15"
        with mock.patch.object(coordinator.SSH, "shell") as shell:
            shell.return_value.stdout = (path + "\n").encode()
            self.assertEqual(coordinator.resolve_python(host)["python"], path)
            self.assertEqual(shell.call_args.args[1], ["", "/opt/homebrew/bin/uv", "3.15"])
            shell.return_value.stdout = b""
            with self.assertRaisesRegex(RuntimeError, "configured Python/uv unavailable"):
                coordinator.resolve_python(host)

    def test_dragonfly_python_default_and_explicit_override(self):
        host, = coordinator.selected_hosts(coordinator.load_site(SITE), "dragonflybsd")
        with mock.patch.object(coordinator.SSH, "shell") as shell:
            for path in ("/usr/local/bin/python3.12", "/custom/python"):
                if "custom" in path:
                    host["tools"]["python"] = path
                shell.return_value.stdout = path.encode()
                self.assertEqual(coordinator.resolve_python(host)["python"], path)
                self.assertEqual(shell.call_args.args[1][0], path)

    def test_native_recipe_changes_preserve_cargo_cache_identity(self):
        spec = {"stages": [{"name": "rust-check", "commands": [["cargo", "check"]]}]}
        versions = {"rustc": {"path": "/managed/rustc", "version": "1"}, "cargo": {"path": "/managed/cargo", "version": "1"}}
        first = runner.cache_identities(spec, {"lurker/native/bsd/patch": {"sha256": "before"}}, versions, {})
        changed = runner.cache_identities(spec, {"lurker/native/bsd/patch": {"sha256": "after"}}, versions, {})
        self.assertEqual(first["cargo_key"], changed["cargo_key"])
        self.assertNotEqual(first["native_key"], changed["native_key"])
        recipe = runner.cache_identities(spec, {"tools/build/backends/build-native.py": {"sha256": "recipe"}}, versions, {})
        self.assertEqual(first["cargo_key"], recipe["cargo_key"])
        self.assertNotEqual(first["native_key"], recipe["native_key"])
        other_stage = runner.cache_identities({"stages": [{"name": "rust-tests", "commands": [["cargo", "test"]]}]}, {}, versions, {})
        self.assertEqual(first["cargo_key"], other_stage["cargo_key"])

    def test_compiler_and_relevant_flags_change_both_cache_identities(self):
        spec = {"stages": []}
        versions = {"rustc": {"path": "/managed/rustc", "version": "1"}}
        first = runner.cache_identities(spec, {}, versions, {})
        for updated_versions, environment in (({"rustc": {"path": "/managed/rustc", "version": "2"}}, {}),
                                               (versions, {"RUSTFLAGS": "-C opt-level=1"}),
                                               (versions, {"CARGO_PROFILE_TEST_DEBUG": "0"})):
            changed = runner.cache_identities(spec, {}, updated_versions, environment)
            self.assertNotEqual(first["cargo_key"], changed["cargo_key"])
            self.assertNotEqual(first["native_key"], changed["native_key"])
        command = {"stages": [{"name": "rust-tests", "commands": [["env", "CARGO_PROFILE_TEST_DEBUG=0", "cargo", "test"]]}]}
        changed = runner.cache_identities(command, {}, versions, {})
        self.assertNotEqual(first["cargo_key"], changed["cargo_key"])
        self.assertNotEqual(first["native_key"], changed["native_key"])
        self.assertEqual(first, runner.cache_identities(spec, {}, versions, {"CARGO_BUILD_JOBS": "8"}))

    def test_shared_inventory_selects_only_explicit_hosts(self):
        site = coordinator.load_site(SITE)
        self.assertEqual(len(site.hosts), 11)
        hosts = coordinator.selected_hosts(site, "macos, dragonflybsd,openbsd")
        self.assertEqual([(h["ssh"], h["os"], h["arch"]) for h in hosts],
                         [("qa-mac", "Darwin", "arm64"), ("qa-dragonfly", "DragonFly", "x86_64"),
                          ("qa-openbsd", "OpenBSD", "amd64")])
        for names in ("", "unknown", "macos,macos", "debian,"):
            with self.subTest(names=names), self.assertRaises(ValueError):
                coordinator.selected_hosts(site, names)

    def test_start_uses_site_limits_and_freezes_only_the_selected_host(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "site.toml"
            config.write_text(SITE.read_text().replace("qa-debian", "my-debian")
                              .replace("parallel_hosts = 2", "parallel_hosts = 4")
                              .replace("[hosts.debian]", "[hosts.debian]\nbuild_jobs = 7")
                              .replace('cache_root = "cache"', 'cache_root = "sdk"'))
            source = {"files": {"tools/standalone/remote/runner.py": {}}}
            argv = ["remote-test.py", "start", "--config", str(config), "--hosts", "debian"]
            with mock.patch.object(coordinator, "STATE", root), mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(coordinator, "source_payload", return_value=(b"archive", source)), \
                 mock.patch.object(subprocess, "check_output", return_value="a" * 40), \
                 mock.patch.object(subprocess, "Popen") as dispatch, redirect_stdout(io.StringIO()):
                self.assertEqual(0, coordinator.main())
                dispatch.assert_called_once()
            manifest = json.loads(next(root.glob("*/manifest.json")).read_text())
            self.assertEqual(manifest["concurrency"], 4)
            job, = manifest["jobs"]
            self.assertEqual(job["host"]["ssh"], "my-debian")
            self.assertEqual(job["host"]["cache_root"], "/srv/build/lurker/sdk/remote-test")
            self.assertEqual(job["host"]["build_jobs"], 7)
            self.assertNotIn("devices", job["host"])


if __name__ == "__main__":
    unittest.main()
