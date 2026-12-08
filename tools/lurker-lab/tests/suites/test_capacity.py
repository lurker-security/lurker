import unittest
from unittest.mock import patch

from lurker_lab.suites.capacity import BUILD_BUDGET, GIB, build_capacity


ROOTS = {name: "/private/" + name for name in ("source_root", "work_root", "cache_root", "result_root")}


def observed(path, free=64 * GIB, device=1):
    return {"path": path, "measured_at": path, "filesystem_device": device,
            "total_bytes": 128 * GIB, "used_bytes": 128 * GIB - free, "free_bytes": free}


class BuildCapacityTests(unittest.TestCase):
    def test_shared_filesystem_requires_the_sum_of_all_build_and_report_budgets(self):
        with patch("lurker_lab.suites.capacity.volume", side_effect=lambda path: observed(path, 20 * GIB)):
            result = build_capacity(ROOTS)
        self.assertFalse(result["ready"])
        self.assertEqual(result["filesystems"]["1"]["required_bytes"], 32 * GIB)
        self.assertEqual(set(result["paths"]), set(BUILD_BUDGET))

    def test_separate_temporary_filesystem_has_its_own_budget(self):
        def measure(path):
            return observed(path, GIB if path == "/tmp" else 31 * GIB, 2 if path == "/tmp" else 1)
        with patch("lurker_lab.suites.capacity.volume", side_effect=measure):
            result = build_capacity(ROOTS)
        self.assertTrue(result["ready"])
        self.assertEqual(result["filesystems"]["2"]["paths"], ["temporary"])
        self.assertEqual(result["filesystems"]["1"]["required_bytes"], 31 * GIB)

    def test_unavailable_volume_or_exhausted_temporary_space_blocks_the_build(self):
        for temporary in (OSError("unavailable"), observed("/tmp", 0, 2)):
            def measure(path):
                if path == "/tmp":
                    if isinstance(temporary, OSError):
                        raise temporary
                    return temporary
                return observed(path)
            with self.subTest(temporary=temporary), patch("lurker_lab.suites.capacity.volume", side_effect=measure):
                self.assertFalse(build_capacity(ROOTS)["ready"])
