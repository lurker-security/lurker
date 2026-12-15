from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.source import private_directory
from lurker_lab.environment.build_inputs import fingerprint
from lurker_lab.environment.linux_filesystem import prepare, recipe_inputs


class LinuxFilesystemTests(unittest.TestCase):
    def test_checkout_includes_the_driver_builder_and_source_helper_in_its_cache_key(self):
        source = Path(__file__).resolve().parents[4]
        recipes = recipe_inputs(source)
        self.assertEqual(recipes[0], "tools/lurker-lab/scripts/prerequisites/build-host-filesystem.py")
        _, inputs = fingerprint(source, recipes, {})
        self.assertIn(recipes[0], inputs["files"])
        self.assertIn("tools/lurker-lab/scripts/backends/build-linux-userspace.py", inputs["files"])
        self.assertIn("lurker/native/linux/userspace/patches/lkl.patch", inputs["files"])

    def test_wrong_private_protocol_cannot_reach_administrator_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = "a" * 64
            output = private_directory(root / "cache/prerequisites/linux-filesystem" / key / "output")
            with patch("lurker_lab.environment.linux_filesystem.fingerprint", return_value=(key, {})), \
                 patch("lurker_lab.environment.linux_filesystem.observe_installation", return_value=None), \
                 patch("shutil.disk_usage", return_value=SimpleNamespace(free=20 * 1024**3)), \
                 patch("lurker_lab.environment.linux_filesystem.command"), \
                 patch("lurker_lab.environment.linux_filesystem.marker", return_value={"exit": 0, "marker": "lurker-userspace-4"}), \
                 patch("lurker_lab.environment.linux_filesystem.install") as install:
                with self.assertRaisesRegex(ValueError, "before administrator"):
                    prepare(SimpleNamespace(tools={"python": "/native/python"}), SimpleNamespace(system="Linux"),
                            {"cache_root": str(root / "cache")}, root, {}, {}, {}, {"operation": "fixture"}, root, apply=True)
                install.assert_not_called()

    def test_insufficient_space_blocks_before_build_or_install(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.linux_filesystem.fingerprint", return_value=("a" * 64, {})), \
             patch("lurker_lab.environment.linux_filesystem.observe_installation", return_value=None), \
             patch("shutil.disk_usage", return_value=SimpleNamespace(free=1)), \
             patch("lurker_lab.environment.linux_filesystem.command") as command, \
             patch("lurker_lab.environment.linux_filesystem.install") as install:
            changes, capability, record = prepare(None, SimpleNamespace(system="Linux"), {"cache_root": directory},
                                                   Path(directory), None, {}, {}, {}, Path(directory), apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(capability["status"], "blocked")
            self.assertEqual(capability["observed"]["free_bytes"], 1)
            self.assertEqual(record["fingerprint"], "a" * 64)
            command.assert_not_called()
            install.assert_not_called()

    def test_verify_cannot_allocate_or_build_a_missing_driver(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.linux_filesystem.observe_installation", return_value=None), \
             patch("lurker_lab.environment.linux_filesystem.command") as command:
            changes, capability, _ = prepare(None, SimpleNamespace(system="Linux"), {}, None, None, {}, {}, {},
                                              Path(directory), apply=False)
            self.assertEqual(changes, [])
            self.assertEqual(capability["status"], "blocked")
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
