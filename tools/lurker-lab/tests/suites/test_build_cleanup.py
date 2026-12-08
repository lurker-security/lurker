from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.build_cleanup import retire_build_target


class BuildCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.job = self.root / "job"
        self.job.mkdir(mode=0o700)
        self.target = self.job / "cargo-target"
        self.target.mkdir(mode=0o755)
        (self.target / "artifact").write_bytes(b"disposable compiled bytes")
        self.evidence = self.job / "evidence.json"
        self.evidence.write_bytes(b"preserve original evidence")

    def test_terminal_worker_removes_only_its_target_and_preserves_link_destinations(self):
        foreign = self.root / "foreign"
        foreign.mkdir()
        (foreign / "payload").write_bytes(b"unrelated payload")
        (self.target / "foreign-link").symlink_to(foreign, target_is_directory=True)
        self.assertEqual(retire_build_target(self.job, eligible=True), {"schema": 1, "clean": True, "status": "removed"})
        self.assertFalse(self.target.exists())
        self.assertEqual((foreign / "payload").read_bytes(), b"unrelated payload")
        self.assertEqual(self.evidence.read_bytes(), b"preserve original evidence")

    def test_retained_native_ownership_preserves_all_build_artifacts(self):
        result = retire_build_target(self.job, eligible=False)
        self.assertFalse(result["clean"])
        self.assertEqual(result["reason"], "native-resources-retained")
        self.assertTrue((self.target / "artifact").is_file())

    def test_target_link_is_retained_without_following_or_unlinking_it(self):
        (self.target / "artifact").unlink()
        self.target.rmdir()
        self.target.symlink_to(self.root, target_is_directory=True)
        result = retire_build_target(self.job, eligible=True)
        self.assertFalse(result["clean"])
        self.assertEqual(result["reason"], "target-ownership")
        self.assertTrue(self.target.is_symlink())
        self.assertTrue(self.evidence.is_file())

    def test_public_job_and_writable_target_are_not_eligible_for_removal(self):
        self.job.chmod(0o755)
        self.assertEqual(retire_build_target(self.job, eligible=True)["reason"], "job-ownership")
        self.job.chmod(0o700)
        self.target.chmod(0o777)
        self.assertEqual(retire_build_target(self.job, eligible=True)["reason"], "target-ownership")
        self.assertTrue(self.target.exists())

    def test_missing_target_is_clean_and_a_removal_error_retains_the_worker(self):
        with patch("lurker_lab.suites.build_cleanup.shutil.rmtree", side_effect=OSError("private filename omitted")) as remove:
            remove.avoids_symlink_attacks = True
            result = retire_build_target(self.job, eligible=True)
        self.assertEqual(result, {"schema": 1, "clean": False, "status": "retained", "reason": "cleanup-unavailable"})
        (self.target / "artifact").unlink()
        self.target.rmdir()
        self.assertEqual(retire_build_target(self.job, eligible=True), {"schema": 1, "clean": True, "status": "absent"})
