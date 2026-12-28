import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.engine import worker, workspace
from lurker_build.engine.stage import BuildStopped
from lurker_build.common.inventory import Host, LAYOUT
from lurker_build.common.transport.ssh import Identity


class BuildWorkerControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.job = Path(temporary.name)
        roots = {key: str(self.job / name) for key, name in LAYOUT.items()}
        self.host = Host("debian", "example", roots, {}, 2, (), False)
        identity = Identity("debian", "Linux", "x86_64", "6", "debian", "12", 1001,
                            str(self.job), "machine", "boot", "/usr/bin/sudo")
        self.request = dict(host={"id": "debian"}, target={"minimums": {}}, operation="build-example", identity=identity.record(),
                            token="a" * 32, python=sys.executable, version="1.2.3", deadline="deadline",
                            assets=dict.fromkeys(worker.LINUX_ASSETS, "a" * 64))
        self.lock = self.enterContext(patch.object(worker, "HostLock")).return_value
        self.enterContext(patch.object(worker, "validate", return_value=(self.host, identity, roots)))
        self.temporary = self.enterContext(patch.object(worker, "prepare_temporary", return_value={"path": str(self.job)}))
        self.retire = self.enterContext(patch.object(worker, "retire_temporary", return_value={"clean": True}))
        self.observe = self.enterContext(patch.object(worker, "observe", return_value=({}, {}, {})))
        self.space = self.enterContext(patch.object(worker, "check_space"))
        self.checkout = self.enterContext(patch.object(worker, "checkout"))
        self.produce = self.enterContext(patch.object(worker, "produce"))

    def test_confirmed_abort_still_releases_the_matching_host_lock(self):
        from lurker_build.common.control import deliver
        deliver(self.job, {"action": "abort", "sequence": 1})
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "ABORTED")
        self.assertFalse(result["lock_retained"])
        self.lock.release.assert_called_once()
        self.produce.assert_not_called()

    def test_blocked_build_retires_scratch_under_its_assigned_parent(self):
        self.host.roots["temp_root"] = str(self.job / "scratch")
        self.observe.side_effect = BuildStopped("BLOCKED", "offline")
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "BLOCKED")
        self.temporary.assert_called_once_with(self.host.roots["temp_root"])
        self.assertEqual(self.retire.call_args.kwargs["temp_root"], self.host.roots["temp_root"])

    def test_openbsd_compiler_limit_respects_login_policy(self):
        import resource
        gib = 1024**3
        for soft, hard, expected in ((gib, 8*gib, 4*gib), (gib, 2*gib, 2*gib),
                                     (gib, resource.RLIM_INFINITY, 4*gib), (6*gib, 8*gib, 6*gib)):
            with (patch.object(resource, "getrlimit", side_effect=[(soft, hard), (expected, hard)]),
                  patch.object(resource, "setrlimit") as change):
                self.assertEqual(worker.compiler_data_limit()["effective"], expected)
                if soft == expected:
                    change.assert_not_called()
                else:
                    change.assert_called_once_with(resource.RLIMIT_DATA, (expected, hard))

    def test_source_operation_cannot_produce_a_release(self):
        self.request["controls"] = list(worker.CONTROLS)
        with patch.object(worker, "validate_sources", side_effect=BuildStopped("FAIL", "B01")) as run:
            result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "FAIL")
        self.assertIsNone(result["package"])
        run.assert_called_once()
        self.produce.assert_not_called()
        self.lock.release.assert_called_once()

    def test_missing_git_identifies_the_tool_and_stops_before_checkout(self):
        self.request["controls"] = list(worker.CONTROLS)
        self.host.tools["git"] = "/unavailable/git"
        self.observe.side_effect = workspace.observe
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("git", result["problem"])
        self.checkout.assert_not_called()
        self.produce.assert_not_called()

    def test_source_preflight_reaches_checkout_without_setup_or_cargo(self):
        self.request["controls"] = list(worker.CONTROLS)
        self.host.tools["cargo"] = "/unavailable/cargo"
        self.observe.side_effect = workspace.observe
        with patch.object(worker, "validate_sources") as controls:
            result = worker.execute(self.request, self.job)
        self.assertEqual(result["identity"]["machine"], self.request["identity"]["machine"])
        self.checkout.assert_called_once()
        selected = self.checkout.call_args.args[3]
        self.assertEqual(selected["python"], sys.executable)
        self.assertIn("git", selected)
        self.assertNotIn("cargo", selected)
        self.assertFalse((self.job / "setup").exists())
        controls.assert_called_once()

    def test_only_missing_target_assets_block_checkout(self):
        missing = next(iter(worker.LINUX_ASSETS))
        del self.request["assets"][missing]
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(missing, result["problem"])
        self.checkout.assert_not_called()

    def test_missing_bsd_prerequisite_stops_before_the_native_build(self):
        for problem in ("yasm", "fuse and libpcsclite"):
            with self.subTest(problem=problem):
                self.observe.side_effect = BuildStopped("BLOCKED", problem)
                result = worker.execute(self.request, self.job)
                self.assertEqual((result["status"], result["problem"]), ("BLOCKED", problem))
                self.checkout.assert_not_called()
                self.produce.assert_not_called()

    def test_timed_out_probe_is_an_error_and_keeps_the_lock(self):
        from types import SimpleNamespace
        with patch("lurker_build.engine.prerequisites.birth_signature", return_value="fixed"):
            self.observe.side_effect = worker.ProbeTimeout(SimpleNamespace(pid=42, args=["pkg-config"]), b"")
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "ERROR")
        self.assertEqual(result["retained"][0]["pid"], 42)
        self.assertTrue(result["lock_retained"])
        self.lock.release.assert_not_called()
        self.produce.assert_not_called()

    def test_blocked_before_checkout(self):
        self.space.side_effect = BuildStopped("BLOCKED", "insufficient storage")
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "BLOCKED")
        self.checkout.assert_not_called()
        self.produce.assert_not_called()
        self.lock.release.assert_called_once()

    def test_first_failure_survives_cleanup_problem(self):
        self.produce.side_effect = BuildStopped("FAIL", "native-build-exit")
        self.retire.return_value = {"clean": False}
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["problem"], "native-build-exit")
        self.assertTrue(result["lock_retained"])
        self.lock.release.assert_not_called()

    def test_native_package_layout_matches_collected_release_and_preserves_evidence(self):
        packages = self.job / "packages"
        candidate = self.job / "output/evidence/b05-candidate.deb"
        candidate.parent.mkdir(parents=True)
        candidate.write_bytes(b"native release")
        package = {"path": "debian/lurker.deb", "sha256": hashlib.sha256(candidate.read_bytes()).hexdigest()}
        self.produce.return_value = candidate, package
        result = worker.execute(self.request, self.job)
        self.assertEqual(result["status"], "PASS")
        root = packages / self.request["operation"]
        self.assertEqual(worker.read_json(root / "manifest.json")["packages"], {"debian": package})
        self.assertEqual((root / package["path"]).read_bytes(), candidate.read_bytes())
        self.assertFalse(result["lock_retained"])
        self.assertEqual(result["artifact"], "evidence/b05-candidate.deb")
        self.produce.assert_called_once()
        self.lock.release.assert_called_once()
