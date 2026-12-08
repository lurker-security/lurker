import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.capacity import GIB, RESERVE, allocated_target, allocation_capacity


def observed(path, free=16 * GIB, device=1):
    return {"path": str(path), "measured_at": str(path), "filesystem_device": device,
            "total_bytes": 64 * GIB, "used_bytes": 64 * GIB - free, "free_bytes": free}


class StageCapacityTests(unittest.TestCase):
    def test_shared_paths_add_allocations_and_reserve_only_once(self):
        with patch("lurker_lab.suites.capacity.volume", side_effect=observed):
            result = allocation_capacity({"work": ("/work", GIB), "reports": ("/reports", GIB)})
        self.assertTrue(result["ready"])
        self.assertEqual(result["filesystems"]["1"]["required_bytes"], 2 * GIB + RESERVE)

    def test_each_filesystem_keeps_its_own_reserve(self):
        with patch("lurker_lab.suites.capacity.volume", side_effect=[
                observed("/work", 2 * GIB), observed("/reports", RESERVE, 2)]):
            result = allocation_capacity({"work": ("/work", GIB), "reports": ("/reports", 1)})
        self.assertFalse(result["ready"])
        self.assertTrue(result["filesystems"]["1"]["ready"])
        self.assertFalse(result["filesystems"]["2"]["ready"])

    def test_unavailable_path_does_not_claim_capacity(self):
        with patch("lurker_lab.suites.capacity.volume", side_effect=OSError("unavailable")):
            result = allocation_capacity({"work": ("/work", GIB)})
        self.assertFalse(result["ready"])
        self.assertEqual(result["paths"]["work"]["error"], "capacity-unavailable")

    def test_negative_additional_allocations_are_a_script_error(self):
        with self.assertRaises(ValueError):
            allocation_capacity({"work": ("/work", -1)})


class AllocatedTargetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "cargo-target"

    def test_absent_target_has_no_existing_credit(self):
        self.assertEqual(allocated_target(self.target), 0)

    def test_count_allocated_blocks_once_for_hardlinks_and_skip_external_symlinks(self):
        self.target.mkdir(mode=0o700)
        payload = self.target / "payload"
        payload.write_bytes(b"x" * 8192)
        os.link(payload, self.target / "alias")
        external = self.root / "external"
        external.mkdir()
        (external / "unrelated").write_bytes(b"x" * 65536)
        (self.target / "external").symlink_to(external, target_is_directory=True)
        self.assertEqual(allocated_target(self.target), payload.stat().st_blocks * 512)

    def test_nested_directory_blocks_are_included(self):
        self.target.mkdir(mode=0o700)
        nested = self.target / "debug"
        nested.mkdir()
        payload = nested / "output"
        payload.write_bytes(b"x" * 8192)
        self.assertEqual(allocated_target(self.target), (nested.stat().st_blocks + payload.stat().st_blocks) * 512)

    def test_root_symlink_and_writable_target_cannot_supply_credit(self):
        self.target.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            allocated_target(self.target)
        self.target.unlink()
        self.target.mkdir()
        self.target.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "ownership"):
            allocated_target(self.target)
