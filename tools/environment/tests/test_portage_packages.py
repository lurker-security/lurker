from unittest.mock import patch
import unittest

from lurker_lab.environment.packages import package_adapter
from lurker_lab.environment.portage_packages import candidate, installed


class PortageTests(unittest.TestCase):
    def test_version_and_slot_are_resolved_by_native_policy(self):
        with patch("lurker_lab.environment.portage_packages.query", return_value="sys-fs/fuse-3.18.3") as query:
            self.assertEqual(installed("sys-fs/fuse:3"), "sys-fs/fuse-3.18.3")
            self.assertEqual(query.call_args.args[0][-1], "sys-fs/fuse:3")
        adapter = package_adapter("emerge", "/usr/bin/sudo")
        self.assertEqual(adapter.argument("sys-fs/fuse:3", "sys-fs/fuse-3.18.3"), "=sys-fs/fuse-3.18.3")
        self.assertIn("--autounmask=n", adapter.install)
        self.assertIn("--usepkg", adapter.install)
        self.assertIn("--getbinpkg", adapter.install)

    def test_invisible_atom_is_reported_before_installation(self):
        with patch("lurker_lab.environment.portage_packages.query", return_value=""):
            with self.assertRaisesRegex(ValueError, "no visible"):
                candidate("package/unknown")


if __name__ == "__main__":
    unittest.main()
