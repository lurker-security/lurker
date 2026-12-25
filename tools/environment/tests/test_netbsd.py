import json
from pathlib import Path
import stat
from types import SimpleNamespace
import tempfile
from unittest.mock import Mock, patch
import unittest

from lurker_lab.environment.doctor import checklist
from lurker_lab.environment.netbsd import MIN_SOCKBUF, prepare, snapshot
from lurker_lab.environment import netbsd
from lurker_lab.environment.profiles import load_profile


EXPECTED = netbsd.expected("builder", "builder")


class NetBSDSettingsTests(unittest.TestCase):
    def test_only_the_existing_private_login_group_can_receive_puffs_access(self):
        identity = SimpleNamespace(sudo="/usr/pkg/bin/sudo", uid=1300)
        account = SimpleNamespace(pw_name="builder", pw_gid=2300)
        accounts = [account]
        group = SimpleNamespace(gr_name="builder", gr_gid=2300, gr_mem=["builder"])
        groups = {group.gr_gid: group}
        device, link, config = Mock(), Mock(), Mock()
        device.stat.return_value = device.lstat.return_value = SimpleNamespace(
            st_uid=0, st_gid=1000, st_mode=stat.S_IFCHR | 0o600)
        link.lstat.return_value = SimpleNamespace(st_uid=0, st_gid=1001, st_mode=stat.S_IFLNK | 0o777)
        config.read_text.return_value = f"vfs.generic.usermount=1\nkern.sbmax={MIN_SOCKBUF}\n"
        paths = {"/dev/putter": device, "/dev/puffs": link, "/etc/sysctl.conf": config}
        os, process = Mock(), Mock()
        os.geteuid.return_value = 0
        os.readlink.return_value = "putter"
        os.getgrouplist.return_value = [account.pw_gid, 1700]
        os.chown.side_effect = os.lchown.side_effect = lambda path, uid, gid: setattr(path.lstat(), "st_gid", gid)

        def chmod(path, mode):
            info = path.lstat()
            info.st_mode = stat.S_IFMT(info.st_mode) | mode

        os.chmod.side_effect = os.lchmod.side_effect = chmod
        sysctls = {"vfs.generic.usermount": "1", "kern.sbmax": str(MIN_SOCKBUF)}
        process.check_output.side_effect = lambda argv, **kw: sysctls[argv[-1]]

        def run(argv, **kwargs):
            self.assertEqual(argv[0], "/bin/sh")
            return SimpleNamespace(returncode=int(device.stat().st_gid not in kwargs["extra_groups"]))

        process.run.side_effect = run

        def command(argv):
            # Run the actual isolated setup script with simulated NetBSD system calls.
            modules = dict(os=os, subprocess=process, sys=SimpleNamespace(argv=["-c", *argv[-3:]]),
                           grp=SimpleNamespace(getgrgid=groups.__getitem__),
                           pwd=SimpleNamespace(getpwuid=lambda uid: account, getpwall=lambda: accounts),
                           pathlib=SimpleNamespace(Path=paths.__getitem__))
            output = []
            with patch.dict("sys.modules", modules):
                exec(argv[-4], {"print": output.append})
            return SimpleNamespace(stdout=output[0])

        with tempfile.TemporaryDirectory() as directory, patch.object(netbsd, "trusted_path"), \
             patch.object(netbsd, "command", command), patch.object(netbsd, "install_x11", side_effect=lambda *a, **kw: []):
            _, before = prepare(identity, directory, apply=False)
            self.assertEqual(before["device_group"], "unmapped GID 1000")
            self.assertEqual(before["link_group"], "unmapped GID 1001")
            self.assertTrue(before["private_group"])
            self.assertFalse(before["login_access"])
            group.gr_mem.append("other")
            steps, shared = prepare(identity, directory, apply=True)
            self.assertEqual(steps, [])
            self.assertFalse(shared["private_group"])
            self.assertEqual(netbsd.puffs_capability(shared)["status"], "blocked")
            group.gr_mem.remove("other")
            accounts.append(SimpleNamespace(pw_name="other", pw_gid=2300))
            self.assertFalse(snapshot(identity)["private_group"])
            with self.assertRaisesRegex(RuntimeError, "private build account group"):
                snapshot(identity, "apply")
            accounts.pop()
            os.chown.assert_not_called()
            os.lchown.assert_not_called()
            steps, after = prepare(identity, directory, apply=True)
            self.assertEqual(steps[0]["before"], before)
            self.assertEqual(after, EXPECTED)
            self.assertEqual(prepare(identity, directory, apply=True), ([], EXPECTED))
            os.chown.assert_called_once_with(device, 0, group.gr_gid)
            os.lchown.assert_called_once_with(link, 0, group.gr_gid)

            # Keep a private supplementary group already in use and the native symlink.
            groups[1700] = SimpleNamespace(gr_gid=1700, gr_name="puffs", gr_mem=["builder"])
            groups[0] = SimpleNamespace(gr_gid=0, gr_name="wheel", gr_mem=["builder"])
            device.lstat().st_gid = 1700
            link.lstat().st_gid = 0
            link.lstat().st_mode = stat.S_IFLNK | 0o777
            group.gr_mem.append("other")
            steps, current = prepare(identity, directory, apply=True)
            self.assertEqual(steps, [])
            self.assertEqual(current["access_group"], "puffs")
            self.assertEqual(netbsd.puffs_capability(current)["status"], "ready")
            self.assertEqual(current["link_group"], "wheel")
            self.assertEqual(current["link_mode"], 0o777)
            groups[1700].gr_mem.append("other")
            self.assertFalse(snapshot(identity)["private_group"])
            group.gr_mem.remove("other")
            group.gr_name = "dedicated"
            steps, current = prepare(identity, directory, apply=True)
            self.assertEqual(current["device_group"], "dedicated")
            self.assertEqual(current["access_group"], "dedicated")
            self.assertEqual(netbsd.puffs_capability(current)["status"], "ready")
            os.lchown.assert_called_once()
            os.lchmod.assert_called_once()
            os.chmod.assert_called_once()
            link.lstat().st_uid = 500
            with self.assertRaises(AssertionError):
                snapshot(identity, "apply")

    def test_doctor_displays_only_mismatched_puffs_settings(self):
        observed = dict(EXPECTED, device_group="unmapped GID 1000", device_mode=0o600, at_boot=None)
        check = netbsd.puffs_capability(observed)
        rows = checklist({"packages": []}, {"system": "NetBSD", "release": "11.1"}, {},
                         {"capabilities": [check]})
        self.assertEqual(rows[-1]["status"], "blocked")
        self.assertIn("/dev/putter group unmapped GID 1000", rows[-1]["found"])
        self.assertIn("/dev/putter mode 0600", rows[-1]["found"])
        self.assertIn("user mounts at boot unset", rows[-1]["found"])
        self.assertIn("/dev/putter group builder", rows[-1]["required"])
        self.assertNotIn("/dev/puffs", rows[-1]["found"])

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
            self.assertEqual(netbsd.install_x11(identity, directory, desktop=False), [])
            self.assertEqual(netbsd.desktop_capability(desktop=False)["status"], "ready")
            fetch.assert_not_called()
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
        original = dict(EXPECTED, usermount="0", login_access=False)
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.netbsd.snapshot", return_value=original) as snapshot:
            self.assertEqual(prepare(SimpleNamespace(), directory, apply=False), ([], original))
            self.assertEqual(snapshot.call_count, 1)


if __name__ == "__main__":
    unittest.main()
