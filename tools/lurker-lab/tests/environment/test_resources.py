from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.resources import measure, processor_memory, volume


class ResourceTests(unittest.TestCase):
    def test_native_memory_uses_the_wide_counter_on_netbsd_and_mac(self):
        for system, program, key in (("NetBSD", "/sbin/sysctl", "hw.physmem64"),
                                     ("Darwin", "/usr/sbin/sysctl", "hw.memsize")):
            with self.subTest(system=system), patch("lurker_lab.environment.resources.subprocess.run",
                    return_value=SimpleNamespace(stdout="17179869184\n")) as run:
                record = processor_memory(system)
            self.assertEqual(record["physical_memory_bytes"], 17179869184)
            self.assertEqual(run.call_args.args[0], [program, "-n", key])

    def test_invalid_memory_or_excessive_concurrency_blocks_before_setup(self):
        for cpus, memory, jobs in ((2, None, 2), (2, 4096, 3), (None, 4096, 1)):
            with self.subTest(cpus=cpus, memory=memory, jobs=jobs), \
                 patch("lurker_lab.environment.resources.processor_memory", return_value={"available_cpus": cpus, "physical_memory_bytes": memory}), \
                 patch("lurker_lab.environment.resources.volume", return_value={"path": "/tmp", "free_bytes": 100}):
                _, capabilities = measure({}, "Linux", jobs, 10)
            self.assertEqual(capabilities[0]["status"], "blocked")

    def test_measure_installation_space_even_when_workspace_has_space(self):
        def observed(path):
            return {"path": path, "filesystem_device": 2 if path == "/usr/local" else 1,
                    "free_bytes": 5 if path == "/usr/local" else 100}
        with patch("lurker_lab.environment.resources.processor_memory", return_value={"available_cpus": 2, "physical_memory_bytes": 4096}), \
             patch("lurker_lab.environment.resources.volume", side_effect=observed):
            record, capabilities = measure({"work_root": "/work"}, "Linux", 2, 10)
        self.assertEqual(record["volumes"]["installation"]["filesystem_device"], 2)
        self.assertEqual(capabilities[1]["status"], "blocked")
        self.assertFalse(capabilities[1]["observed"]["installation"]["reserve_available"])

    def test_small_probe_temporary_volume_does_not_need_the_build_volume_reserve(self):
        def observed(path):
            return {"path": path, "free_bytes": 128 * 1024**2 if path == "/tmp" else 10 * 1024**3}
        with patch("lurker_lab.environment.resources.processor_memory", return_value={"available_cpus": 2, "physical_memory_bytes": 4096}), \
             patch("lurker_lab.environment.resources.volume", side_effect=observed):
            _, capabilities = measure({"work_root": "/work"}, "Linux", 2, 2 * 1024**3)
        self.assertEqual(capabilities[1]["status"], "ready")
        self.assertEqual(capabilities[1]["expected"]["minimum_free_bytes"]["temporary"], 64 * 1024**2)
        self.assertEqual(capabilities[1]["expected"]["minimum_free_bytes"]["work_root"], 2 * 1024**3)

    def test_measure_missing_destination_at_its_existing_parent_without_creating_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "not-created" / "child"
            record = volume(destination)
            self.assertEqual(record["measured_at"], str(root.resolve()))
            self.assertEqual(record["filesystem_device"], root.stat().st_dev)
            self.assertGreater(record["free_bytes"], 0)
            self.assertFalse(destination.parent.exists())
            (root / "dangling").symlink_to(root / "absent")
            with self.assertRaisesRegex(ValueError, "dangling"):
                volume(root / "dangling" / "child")


if __name__ == "__main__":
    unittest.main()
