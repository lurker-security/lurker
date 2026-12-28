import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.common import scratch
from lurker_build.common.layout import use_build_defaults


class ScratchTests(unittest.TestCase):
    def test_standalone_build_uses_lab_defaults_and_respects_managed_paths(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(scratch, "BASE", Path(temp).resolve()), \
                patch.dict(os.environ, {"MAVEN_OPTS": "-Xmx1g"}, clear=True):
            workspace = scratch.BASE / "workspace"
            use_build_defaults()
            self.assertEqual(os.environ["TMPDIR"], str(workspace / "tmp"))
            self.assertEqual(os.environ["MAVEN_OPTS"], f"-Xmx1g -Dmaven.repo.local={workspace}/cache/maven")
            for key, leaf in (("CARGO_HOME", "cargo"), ("GOPATH", "go"), ("GOCACHE", "go-build")):
                self.assertEqual(os.environ[key], str(workspace / "cache" / leaf))
            os.environ.update(CARGO_HOME="/other/cargo", MAVEN_OPTS="-Dmaven.repo.local=/custom")
            use_build_defaults()
            self.assertEqual(os.environ["CARGO_HOME"], "/other/cargo")
            self.assertEqual(os.environ["MAVEN_OPTS"], "-Dmaven.repo.local=/custom")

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
