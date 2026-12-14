from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.build.stage import BuildStopped
from lurker_lab.build.workspace import check_space, checkout
from lurker_lab.common.capacity import GIB, RESERVE


class WorkspaceControls(unittest.TestCase):
    def test_capacity_groups_all_release_consumers_and_reports_shortage(self):
        report = {}
        volume = {"filesystem_device": 5, "free_bytes": 13 * GIB}
        with patch("lurker_lab.common.capacity.volume", return_value=volume), self.assertRaises(BuildStopped) as error:
            check_space("/work", {"cache_root": "/cache"}, "/tmp", {"CARGO_HOME": "/cargo"}, "B04", report)
        self.assertEqual(error.exception.status, "BLOCKED")
        detail = report["capacity"]["B04"]["filesystems"]["5"]
        self.assertEqual(detail["required_bytes"], 13 * GIB + GIB // 2 + RESERVE)
        self.assertEqual(detail["free_bytes"], 13 * GIB)
        for field in ("/work", detail["free_bytes"], detail["required_bytes"]):
            self.assertIn(str(field), str(error.exception))

    def test_private_checkout_rejects_changed_lockfile(self):
        with tempfile.TemporaryDirectory() as root:
            job = Path(root)
            product = dict(commit="a" * 40, tree="b" * 40)
            def clone(bundle, path, expected, git_path):
                path.mkdir()
                (path / "Cargo.lock").write_bytes(b"changed")
                return dict(product, dirty=False)
            request = dict(operation="test", product=product, lockfile_sha256="c" * 64, bundle="fixture")
            with patch("lurker_lab.build.workspace.checkout_source", clone), self.assertRaisesRegex(ValueError, "checkout"):
                checkout(job, request, {"source_root": root}, {"git": "/usr/bin/git"}, {})
