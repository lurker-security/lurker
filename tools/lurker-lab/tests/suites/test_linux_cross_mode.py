from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.development_catalog import development_catalog
from lurker_lab.suites.linux_cross_mode_control import CrossMode
from lurker_lab.suites.operations import supported_operations


class CrossModeTests(unittest.TestCase):
    def test_new_pilot_uses_the_standard_installed_package_dependency(self):
        registry = supported_operations("archlinux")
        catalog, rows = development_catalog(["archlinux"], "1" * 64, registry, suite="linux-cross-mode")
        self.assertEqual(catalog["kind"], "cross-mode-pilot")
        case, = [row for row in rows if row["id"] == "L02"]
        self.assertEqual(case["requires"][0].split("/")[:2], ["archlinux", "B05"])
        self.assertEqual(catalog["recipes"][case["recipe_sha256"]]["operation"], "linux-cross-mode")
        with self.assertRaisesRegex(ValueError, "linux-cross-mode"):
            development_catalog(["archlinux"], "1" * 64, registry - {"linux-cross-mode"}, suite="linux-cross-mode")

    def test_race_requires_one_matching_live_mount_and_no_signal_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup", root, root / "runtime")
            for losing_status, expected in ((1, "privileged"), (-9, None), (0, None)):
                with self.subTest(losing_status=losing_status):
                    first = Mock(**{"poll.return_value": None, "wait.return_value": 0})
                    second = Mock(**{"poll.return_value": None, "wait.return_value": losing_status})
                    with patch("lurker_lab.suites.linux_cross_mode_control.subprocess.Popen", side_effect=[first, second]) as start, \
                         patch("lurker_lab.suites.linux_cross_mode_control.mount_at",
                               side_effect=lambda path: (9, "253:1", "ext4", "/dev/mapper/lurker-test", ["rw"])
                               if path == case.mounts["privileged"] else None):
                        self.assertEqual(case.race(), expected)
                    self.assertEqual([call.args[0][1:3] for call in start.call_args_list],
                                     [["mount", "--privileged"], ["mount", "--unprivileged"]])

    def test_native_command_timeout_retains_the_fixture(self):
        case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup",
                         Path("/private-test"), Path("/private-test/runtime"))
        with patch("lurker_lab.suites.linux_cross_mode_control.subprocess.run",
                   side_effect=subprocess.TimeoutExpired(["operation"], 120)):
            with self.assertRaises(subprocess.TimeoutExpired):
                case.run(["operation"])
        self.assertFalse(case.safe_fixture_cleanup())


if __name__ == "__main__":
    unittest.main()
