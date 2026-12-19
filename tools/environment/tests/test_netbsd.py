import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.environment.netbsd import EXPECTED, MIN_SOCKBUF, prepare, snapshot
from lurker_lab.environment import netbsd
from lurker_lab.environment.profiles import load_profile


class NetBSDSettingsTests(unittest.TestCase):
    def test_x11_inspection_detects_partial_native_sets_without_installation(self):
        with patch.object(netbsd, "missing_x11", return_value=["xcomp", "xetc"]), \
             patch.object(netbsd.os, "access", return_value=False), patch.object(netbsd, "fetch_pinned") as fetch:
            result = netbsd.desktop_capability()
            self.assertEqual(result["status"], "blocked")
            self.assertEqual(result["observed"]["missing"], ["xcomp", "xetc", "xbase", "xserver"])
            fetch.assert_not_called()

    def test_x11_sets_cover_the_selected_profile(self):
        profile = load_profile("netbsd")
        self.assertRegex(netbsd.RELEASE, "^" + profile["release_pattern"] + "$")
        self.assertEqual(set(netbsd.X11_SETS), set(netbsd.NETBSD["x11"]))

    def test_only_matching_release_installs_missing_x11_members(self):
        identity = SimpleNamespace(system="NetBSD", arch=netbsd.ARCH, release="other", sudo="/usr/pkg/bin/sudo")
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(netbsd, "missing_x11", return_value=["xserver"]), \
             patch.object(netbsd, "fetch_pinned") as fetch, patch.object(netbsd.subprocess, "run") as run:
            self.assertEqual(netbsd.install_x11(identity, directory), [])
            fetch.assert_not_called()
            identity.release = netbsd.RELEASE
            archive = Path(directory) / "xserver"
            archive.touch()
            fetch.return_value = archive
            with patch.object(Path, "is_file", return_value=True):
                changes = netbsd.install_x11(identity, directory)
            self.assertEqual([change["id"] for change in changes], ["netbsd-xserver"])
            source = fetch.call_args.args[0]
            self.assertEqual(source["url"], netbsd.X11_URL + "xserver.tar.xz")
            argv = run.call_args.args[0]
            self.assertEqual(argv[-2:], [source["sha256"], "./usr/X11R7/bin/Xvfb"])
            self.assertIn('/usr/bin/sha256 -q "$archive"', argv[4])
            self.assertIn('/usr/bin/tar -xkpf', argv[4])
            self.assertEqual(list(Path(directory).iterdir()), [archive])

    def test_libperfuse_requires_sufficient_socket_limits_now_and_at_boot(self):
        identity = SimpleNamespace(sudo="/usr/pkg/bin/sudo", uid=123)
        for live, boot in ((262144, MIN_SOCKBUF), (MIN_SOCKBUF, 0), (MIN_SOCKBUF, 2 * MIN_SOCKBUF)):
            state = {"sbmax": live, "sbmax_at_boot": boot}
            with self.subTest(**state), patch.object(netbsd, "trusted_path") as trust, \
                 patch.object(netbsd, "command") as command:
                command.return_value.stdout = json.dumps(state)
                self.assertEqual(snapshot(identity), {"sbmax_ready": live >= MIN_SOCKBUF,
                                                      "sbmax_at_boot_ready": boot >= MIN_SOCKBUF})
                trust.assert_called_once_with(netbsd.NATIVE_PYTHON)
                self.assertEqual(command.call_args.args[0][2], netbsd.NATIVE_PYTHON)
                self.assertEqual(command.call_args.args[0][-3:], ["inspect", "123", "4194304"])

    def test_repeat_and_read_only_verification(self):
        identity = SimpleNamespace(system="NetBSD", arch=netbsd.ARCH, release=netbsd.RELEASE)
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(netbsd, "missing_x11", return_value=[]), \
             patch("lurker_lab.environment.netbsd.snapshot", return_value=EXPECTED) as snapshot:
            self.assertEqual(prepare(identity, directory, apply=True), ([], EXPECTED))
            snapshot.assert_called_once_with(unittest.mock.ANY)
        original = dict(EXPECTED, usermount="0", member=False)
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.netbsd.snapshot", return_value=original) as snapshot:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=False), ([], original))
            self.assertEqual(snapshot.call_count, 1)


if __name__ == "__main__":
    unittest.main()
