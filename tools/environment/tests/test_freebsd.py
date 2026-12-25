from types import SimpleNamespace
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.freebsd import CONFIGURE, EXPECTED, prepare, snapshot


class FreeBSDTests(unittest.TestCase):
    def test_native_module_and_device_need_no_permission_override(self):
        for modules, loader in (("fusefs", None), ("", '"YES"')):
            def setting(path, key):
                return "1" if key == "vfs.usermount" else loader

            with self.subTest(modules=modules), patch("lurker_lab.environment.freebsd.last_setting", setting), \
                 patch("lurker_lab.environment.freebsd.command", side_effect=[
                     SimpleNamespace(returncode=0), SimpleNamespace(stdout=modules), SimpleNamespace(stdout="1")]):
                self.assertEqual(snapshot(), EXPECTED)
        self.assertNotIn("devfs.conf", CONFIGURE)
        self.assertNotIn("chmod", CONFIGURE)

    def test_inactive_module_with_boot_setting_only_needs_runtime_load(self):
        initial = EXPECTED | {"module": {"loaded": False, "at_boot": True}}
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.freebsd.snapshot", side_effect=[initial, EXPECTED]), \
             patch("lurker_lab.environment.freebsd.command") as run:
            changes, observed = prepare(SimpleNamespace(sudo="/usr/local/bin/sudo"), directory, apply=True)
            self.assertEqual([step["id"] for step in changes], ["freebsd-module"])
            self.assertEqual(run.call_args.args[0][-2:], ["module", "ready"])
            self.assertEqual(observed, EXPECTED)

    def test_repeat_setup_makes_no_native_changes(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.freebsd.snapshot", return_value=EXPECTED), \
             patch("lurker_lab.environment.freebsd.command") as command:
            changes, observed = prepare(SimpleNamespace(sudo="/usr/local/bin/sudo"), directory, apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(observed, EXPECTED)
            command.assert_not_called()

    def test_verify_preserves_unconfigured_native_settings(self):
        original = {"module": {}, "usermount": {}}
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.freebsd.snapshot", return_value=original), \
             patch("lurker_lab.environment.freebsd.command") as command:
            changes, observed = prepare(SimpleNamespace(sudo="/usr/local/bin/sudo"), directory, apply=False)
            self.assertEqual(changes, [])
            self.assertEqual(observed, original)
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
