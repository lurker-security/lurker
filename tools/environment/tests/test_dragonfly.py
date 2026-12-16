from types import SimpleNamespace
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.dragonfly import EXPECTED, prepare


class DragonFlyTests(unittest.TestCase):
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
