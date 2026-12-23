import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common import scratch


class ScratchTests(unittest.TestCase):
    def test_qa_mounts_use_the_persistent_job_root_even_with_another_tmpdir(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(scratch, "BASE", Path(temp).resolve()):
            work = scratch.BASE / "workspace"
            work.mkdir(mode=0o700)
            with patch.dict(os.environ, TMPDIR=temp):
                self.assertEqual(scratch.qa_workspace(), work / "test")
                self.assertEqual(scratch.qa_workspace().stat().st_mode & 0o777, 0o700)
            with patch("os.geteuid", return_value=0), self.assertRaises(ValueError):
                scratch.qa_workspace()
            (work / "test").rmdir()
            (work / "test").symlink_to(work)
            with self.assertRaises(ValueError):
                scratch.qa_workspace()

    def test_use_the_private_workspace_only(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(scratch, "BASE", Path(temp)), \
             patch("os.geteuid", return_value=1000), patch.dict(os.environ, TMPDIR="/tmp"):
            root = scratch.scratch_root()
            self.assertEqual(root, Path(temp).resolve() / "workspace/tmp")
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            custom = Path(temp) / "private"
            os.environ["TMPDIR"] = str(custom)
            self.assertEqual(scratch.scratch_root(), custom.resolve())
            custom.chmod(0o755)
            with self.assertRaises(ValueError):
                scratch.scratch_root()
            self.assertEqual(custom.stat().st_mode & 0o777, 0o755)
            custom.rmdir()
            custom.symlink_to(root)
            with self.assertRaises(ValueError):
                scratch.scratch_root()
