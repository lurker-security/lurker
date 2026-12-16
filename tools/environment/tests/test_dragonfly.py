from pathlib import Path
from types import SimpleNamespace
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.dragonfly import EXPECTED, prepare


class DragonFlyTests(unittest.TestCase):
    def test_missing_module_keeps_fuse_blocked_without_stopping_apply(self):
        original = {"device": False, "at_boot": None, "mode": None, "rule": None}
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.dragonfly.snapshot", return_value=original), \
             patch("lurker_lab.environment.dragonfly.command", return_value=SimpleNamespace(stdout=directory)) as command:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=True), ([], original))
            self.assertNotEqual(original, EXPECTED)
            command.assert_called_once_with(["/sbin/sysctl", "-n", "kern.module_path"])
            self.assertFalse(list(Path(directory).iterdir()))

    def test_apply_loads_and_checks_available_module(self):
        original = {"device": False, "at_boot": None, "mode": None, "rule": None}
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.dragonfly.snapshot", side_effect=(original, EXPECTED, EXPECTED)), \
             patch("lurker_lab.environment.dragonfly.command") as command:
            (Path(directory) / "fuse.ko").touch()
            command.return_value.stdout = f"{directory}/missing;{directory}\n"
            changes, observed = prepare(SimpleNamespace(sudo="/usr/local/bin/sudo"), directory, apply=True)
            self.assertEqual(observed, EXPECTED)
            self.assertEqual(changes[0]["status"], "ready")
            self.assertEqual(command.call_args.args[0][:3], ["/usr/local/bin/sudo", "-n", "/bin/sh"])

    def test_current_setting_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.dragonfly.snapshot", return_value=EXPECTED), \
             patch("lurker_lab.environment.dragonfly.command") as command:
            changes, observed = prepare(SimpleNamespace(sudo="/usr/local/bin/sudo"), directory, apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(observed, EXPECTED)
            command.assert_not_called()

    def test_verify_does_not_load_a_module(self):
        original = {"device": False, "at_boot": None, "mode": None, "rule": None}
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.dragonfly.snapshot", return_value=original), \
             patch("lurker_lab.environment.dragonfly.command") as command:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=False), ([], original))
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
