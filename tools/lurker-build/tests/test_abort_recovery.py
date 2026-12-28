from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.build_temporary import prepare_temporary
from lurker_build.engine import abort_recovery as recovery
from lurker_build.engine.retention import remove_build


class AbortRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.work = self.job / "work/b04"
        self.journal = self.work / "native-build-pipeline"
        self.journal.mkdir(parents=True)
        self.process = dict(pid=12345, signature="birth", signature_tz="UTC")
        self.item = dict(host="macos", operation="build-example", status="ERROR", package=None, lock_retained=True,
                         stages=[dict(stage="B04", status="ABORTED")],
                         retained=[dict(kind="process", operation="native-build-exit", **self.process),
                                   dict(kind="macos-artifact-ownership", operation=str(self.journal), reason="protocol"),
                                   dict(kind="workspace", stage="B04")])
        atomic_json(self.job / "terminal.json", self.item)
        self.digest = sha256_file(self.job / "terminal.json")
        atomic_json(self.work / "native-build-exit/process.json", self.process)
        atomic_json(self.job / "worker.json", {"pid": 12346})
        atomic_json(self.job / "operator.json", {"action": "abort", "sequence": 2})
        atomic_json(self.job / "temporary.json", prepare_temporary(self.job))
        (self.job / "cargo-target").mkdir()
        self.enterContext(patch("os.kill", side_effect=ProcessLookupError))
        self.group = self.enterContext(patch("os.killpg", side_effect=ProcessLookupError))

    def cleanup(self, owned=True):
        return recovery.clean_abort(self.job, self.digest, str(self.job), owned)

    def test_replay_preserves_original_receipt_and_requires_saved_cleanup(self):
        self.assertTrue(recovery.recoverable(self.item))
        with self.assertRaises(ValueError):
            self.cleanup(owned=False)
        proof = self.cleanup()
        self.assertFalse((self.job / "cargo-target").exists())
        self.assertEqual(self.cleanup(owned=False), proof)
        result = recovery.resolved(self.item, proof)
        self.assertEqual(result["status"], "ABORTED")
        self.assertFalse(result["lock_retained"])
        self.assertEqual(read_json(self.job / "terminal.json"), self.item)
        with self.assertRaises(ValueError):
            recovery.resolved(self.item | {"operation": "different"}, proof)

    def test_live_group_changed_process_or_possible_image_keeps_lock_and_target(self):
        self.group.side_effect = None
        with self.assertRaises(ValueError):
            self.cleanup()
        self.group.side_effect = ProcessLookupError
        (self.journal / "dmg").mkdir()
        with self.assertRaises(ValueError):
            self.cleanup()
        (self.journal / "dmg").rmdir()
        atomic_json(self.work / "native-build-exit/process.json", self.process | {"pid": 12347})
        with self.assertRaises(ValueError):
            self.cleanup()
        self.assertTrue((self.job / "cargo-target").exists())
        self.assertFalse((self.job / "abort-cleanup.json").exists())

    def test_other_retained_resources_and_foreign_owner_block_release(self):
        self.assertFalse(recovery.recoverable(self.item | {"retained": self.item["retained"] + [{"kind": "image"}]}))
        self.assertFalse(recovery.recoverable(self.item | {"stages": [dict(stage="B04", status="FAIL")]}))
        self.assertFalse(recovery.recoverable(self.item | {"host": "debian"}))
        lock, transport = Mock(), Mock()
        lock.inspect.return_value = {"operation": "different"}
        with self.assertRaises(ValueError):
            recovery.recover(transport, lock, {}, self.job, self.item, str(self.job), 30)
        lock.release.assert_not_called()
        transport.python.assert_not_called()

    def test_lock_release_only_after_verification_and_local_replay(self):
        proof = self.cleanup()
        lock, transport = Mock(), Mock()
        lock.inspect.return_value = lock.owner.return_value = {"operation": "build-example"}
        request = dict(python="python", tools_path="tools.zip", tools_sha256="digest")
        transport.python.return_value.stdout = b'{"cleanup":{},"terminal_sha256":"other"}'
        with self.assertRaises(ValueError):
            recovery.recover(transport, lock, request, self.job, self.item, str(self.job), 30)
        lock.release.assert_not_called()
        transport.python.return_value.stdout = (self.job / "abort-cleanup.json").read_bytes()
        result = recovery.recover(transport, lock, request, self.job, self.item, str(self.job), 30)
        lock.release.assert_called_once()
        atomic_json(self.job / "progress.json", dict(lock=False, abort_cleanup=proof))
        self.assertEqual(recovery.collected_result(self.job, self.item), result)

    def test_expiry_requires_matching_worker_proof(self):
        proof = self.cleanup()
        job = self.job / self.item["operation"]
        job.mkdir(mode=0o700)
        roots = {key: str(self.job / key) for key in ("source_root", "package_root", "work_root")}
        roots["build_root"] = str(self.job)
        atomic_json(job / "terminal.json", self.item)
        atomic_json(job / "request.json", {"token": "owner"})
        args = (roots, "macos", job.name, job.name, False, None, "owner", proof)
        atomic_json(job / "abort-cleanup.json", {"terminal_sha256": "other"})
        with self.assertRaises(ValueError):
            remove_build(*args)
        self.assertTrue(job.exists())
        atomic_json(job / "abort-cleanup.json", proof)
        remove_build(*args)
        self.assertFalse(job.exists())
