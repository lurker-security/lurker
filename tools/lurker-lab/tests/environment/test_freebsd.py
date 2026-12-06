from types import SimpleNamespace
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.freebsd import EXPECTED, prepare


class FreeBSDTests(unittest.TestCase):
    def test_repeat_setup_makes_no_native_changes(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.freebsd.snapshot", return_value=EXPECTED), \
             patch("lurker_lab.environment.freebsd.command") as command:
            changes, observed = prepare(SimpleNamespace(sudo="/usr/local/bin/sudo"), directory, apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(observed, EXPECTED)
            command.assert_not_called()

    def test_verify_preserves_unconfigured_native_settings(self):
        original = {"module": {}, "usermount": {}, "device": {}}
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.freebsd.snapshot", return_value=original), \
             patch("lurker_lab.environment.freebsd.command") as command:
            changes, observed = prepare(SimpleNamespace(sudo="/usr/local/bin/sudo"), directory, apply=False)
            self.assertEqual(changes, [])
            self.assertEqual(observed, original)
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
