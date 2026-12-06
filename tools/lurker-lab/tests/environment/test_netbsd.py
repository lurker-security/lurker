from types import SimpleNamespace
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.netbsd import EXPECTED, prepare


class NetBSDSettingsTests(unittest.TestCase):
    def test_repeat_and_read_only_verification(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.netbsd.snapshot", return_value=EXPECTED) as snapshot:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=True), ([], EXPECTED))
            snapshot.assert_called_once_with(unittest.mock.ANY)
        original = dict(EXPECTED, usermount="0", member=False)
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.netbsd.snapshot", return_value=original) as snapshot:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=False), ([], original))
            self.assertEqual(snapshot.call_count, 1)


if __name__ == "__main__":
    unittest.main()
