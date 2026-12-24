"""Verify FreeBSD shutdown admission and watchdog evidence."""

import os
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[2] / "cases/test-freebsd-shutdown-cohort.py"
NATIVE = runpy.run_path(str(SCRIPT))
CONFIGURE = NATIVE["configured_cohort"]
BUDGET = NATIVE["measured_budget"]
MEASURE = NATIVE["measure_cohort"]
CLOSED = NATIVE["closed_fixture"]
RETIRE = NATIVE["retire_fixture"]
AFTER_REBOOT = NATIVE["reopened_guest"]


def root_table():
    return "/dev/gpt/rootfs / ufs rw 1 1\n"


class FreeBSDShutdownCohortTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.service = Path(directory) / "lurker_shutdown"
        self.service.write_text("# KEYWORD: shutdown\n")
        self.service.chmod(0o755)
        self.target = Path("/srv/build/lurker/protected/lab/freebsd-shutdown/mount point")
        self.commands = {
            ("/usr/sbin/service", "-e"): str(self.service) + "\n",
            ("/usr/sbin/sysrc", "-n", "local_startup"): directory + "\n",
            ("/sbin/rcorder", "-k", "shutdown"): str(self.service) + "\n",
            ("/usr/sbin/service", "lurker_shutdown", "oneplan"): "root\t" + str(self.target) + "\n",
            ("/usr/sbin/sysrc", "-n", "rcshutdown_timeout"): "90\n",
            ("/sbin/sysctl", "-n", "kern.boottime"): "{ sec = 1796840191, usec = 737170 } Wed Dec  9 18:16:31 2026\n",
        }
        self.enterContext(patch.dict(CONFIGURE.__globals__, {"SERVICE": self.service, "PACKAGE_SCRIPT": self.service,
                                                           "administrator_file": lambda path: path.read_bytes()}))

    def query(self, argv, *, diagnostics=False):
        if argv[:3] == ["/sbin/rcorder", "-k", "shutdown"]:
            self.assertTrue(diagnostics)
            self.assertIn(str(self.service), argv[3:])
            argv = argv[:3]
        return self.commands[tuple(argv)]

    def test_admits_exactly_the_enabled_ordered_cohort(self):
        config = CONFIGURE("test-login", self.target, self.query)
        self.assertEqual((config["status"], config["account"], config["mountpoint"], config["watchdog_seconds"],
                          config["shutdown_order_index"]), ("configured", "test-login", str(self.target), 90, 0))
        self.assertEqual(config["shutdown_account"], "root")
        self.assertEqual(len(config["cohort_sha256"]), 64)
        self.assertEqual(len(config["service_sha256"]), 64)

    def test_refuses_a_disabled_unordered_or_different_cohort(self):
        for command, response in ((("/usr/sbin/service", "-e"), ""),
                                  (("/sbin/rcorder", "-k", "shutdown"), ""),
                                  (("/usr/sbin/service", "lurker_shutdown", "oneplan"), "test-login\t" + str(self.target) + "\n"),
                                  (("/usr/sbin/service", "lurker_shutdown", "oneplan"), "root\t/another\n"),
                                  (("/usr/sbin/sysrc", "-n", "rcshutdown_timeout"), "0\n")):
            with self.subTest(command=command), patch.dict(self.commands, {command: response}):
                with self.assertRaises(ValueError):
                    CONFIGURE("root", self.target, self.query)

    def test_budget_requires_a_matching_successful_close_and_positive_time_left(self):
        config = CONFIGURE("root", self.target, self.query)
        backing = {"path": "/fixture/image", "device": 10, "inode": 20, "bytes": 512 * 1024**2}
        result = {"boot": config["boot"], "cohort_sha256": config["cohort_sha256"],
                  "status": "completed", "exit": 0, "elapsed_ms": 12900, "backing": backing}
        self.assertEqual(BUDGET(config, result, backing)["watchdog_remaining_ms"], 77100)
        ufs = result | {"mount_filesystem": "ufs"}
        self.assertEqual(BUDGET(config, ufs, backing, filesystem="ufs")["watchdog_remaining_ms"], 77100)
        with self.assertRaises(ValueError):
            BUDGET(config, ufs, backing)
        for change in ({"elapsed_ms": 90000}, {"exit": 1}, {"boot": "another"}, {"cohort_sha256": "0" * 64},
                       {"backing": backing | {"inode": 21}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                BUDGET(config, result | change, backing)
        with self.assertRaisesRegex(ValueError, "JSON object"):
            BUDGET(config, [], backing)

    def test_rehearsal_accepts_only_the_owned_geli_mount_and_released_provider(self):
        root = self.service.parent
        target = root / "mount point"
        target.mkdir(mode=0o700)
        source = root / "original.img"
        with source.open("xb") as image:
            image.truncate(512 * 1024**2)
        source.chmod(0o600)
        info = source.stat()
        provider = "/dev/md9999.eli"
        escaped_target = str(target).replace(" ", "\\040")
        mounted = root_table() + f"{provider} {escaped_target} fusefs rw 0 0\n"
        geom = ("Geom name: md9999\nProviders:\n1. Name: md9999\n"
                f"type: vnode\naccess: read-write\nlength: {info.st_size}\nident: MD-DEV{info.st_dev}-INO{info.st_ino}\n")
        command = ("/usr/sbin/service", "lurker_shutdown", "oneplan")
        onestop = ["/usr/sbin/service", "lurker_shutdown", "onestop"]
        calls = []

        def query(argv, *, diagnostics=False, timeout=30):
            calls.append(argv)
            if argv == ["/sbin/mount", "-p"]:
                return root_table() if onestop in calls else mounted
            if argv == onestop:
                self.assertEqual(timeout, 90)
                return "Closed native BSD container.\n"
            return self.query(argv, diagnostics=diagnostics)

        md_query = ("/sbin/geom", "md", "list", "md9999")
        with (patch.dict(MEASURE.__globals__, {"FIXTURE": root, "administrator_path": Mock(), "SESSIONS": root / "sessions"}),
              patch.dict(self.commands, {command: "root\t" + str(target) + "\n", ("/sbin/geom", "md", "list"): ""}),
              patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid()))):
            with patch.dict(self.commands, {md_query: geom.replace(f"-INO{info.st_ino}", "-INO0")}):
                with self.assertRaisesRegex(ValueError, "differs from the assigned backing file"):
                    MEASURE("root", source, target, query)
                self.assertNotIn(onestop, calls)
            with (patch.dict(self.commands, {md_query: geom}), patch("os.path.lexists", return_value=False),
                  patch("time.monotonic_ns", side_effect=(0, 12345000000))):
                result = MEASURE("root", source, target, query)
        self.assertEqual(result["rehearsal"]["closed_provider"], provider)
        self.assertEqual(result["measured_close_ms"], 12345)
        self.assertEqual(calls.count(onestop), 1)

    def test_rehearsal_refuses_an_unassigned_mountpoint_before_query(self):
        query = Mock()
        with self.assertRaisesRegex(ValueError, "assigned shutdown fixture"):
            MEASURE("root", Path("/another/image"), Path("/another/mountpoint"), query)
        query.assert_not_called()

    def test_closed_fixture_refuses_an_original_live_memory_disk_or_session(self):
        root = self.service.parent
        mount = root / "mount"
        mount.mkdir()
        sessions = root / "sessions"
        sessions.mkdir()
        source = root / "vault.img"
        source.touch()
        backing = {"path": str(source), "device": 9, "inode": 17, "bytes": 512 * 1024**2}
        commands = {("/sbin/mount", "-p"): root_table(), ("/sbin/geom", "md", "list"): "ident: MD-DEV9-INO72\n"}
        query = lambda argv: commands[tuple(argv)]
        with patch.dict(CLOSED.__globals__, {"SESSIONS": sessions, "administrator_path": Mock(),
                                             "backing_file": Mock(return_value=backing)}):
            self.assertEqual(CLOSED("root", source, mount, query), backing)
            with patch.dict(commands, {("/sbin/geom", "md", "list"): "  ident: MD-DEV9-INO17\n"}):
                with self.assertRaisesRegex(ValueError, "memory disk is still attached"):
                    CLOSED("root", source, mount, query)
            (sessions / "active.json").write_text('{"source": "' + str(source) + '"}')
            with self.assertRaisesRegex(ValueError, "session still refers"):
                CLOSED("root", source, mount, query)

    def test_reopen_requires_a_new_boot_and_the_same_guest_service_and_backing(self):
        config = CONFIGURE("root", self.target, self.query)
        guest = {"machine": "4fb04770-1560-49c7-afea-d28399cd21e8", "release": "15.1-RELEASE-p8",
                 "cli_sha256": "a" * 64}
        backing = {"path": "/fixture/image", "device": 10, "inode": 20, "bytes": 512 * 1024**2}
        receipt = config | {"status": "ready", "guest": guest, "backing": backing}
        after = config | {"boot": "{ sec = 1796840291, usec = 8170 } Wed Dec  9 18:18:11 2026"}
        current = backing | {"device": 12}
        self.assertEqual(AFTER_REBOOT(after, receipt, current, guest), after | {
            "status": "ready-to-reopen", "previous_boot": config["boot"], "guest": guest, "backing": current})
        for current_config, current_backing, current_guest in (
                (config, current, guest), (after | {"cohort_sha256": "0" * 64}, current, guest),
                (after | {"watchdog_seconds": 17}, current, guest),
                (after, current | {"inode": 21}, guest), (after, current, guest | {"cli_sha256": "b" * 64})):
            with self.subTest(config=current_config, backing=current_backing, guest=current_guest):
                with self.assertRaises(ValueError):
                    AFTER_REBOOT(current_config, receipt, current_backing, current_guest)

    def test_retirement_removes_only_the_exact_closed_fixture_file(self):
        source = self.service.parent / "vault.img"
        source.write_bytes(b"test fixture")
        info = source.stat()
        closed = {"status": "closed", "backing": {"device": info.st_dev, "inode": info.st_ino, "bytes": info.st_size}}
        with self.assertRaisesRegex(ValueError, "closed shutdown image receipt"):
            RETIRE(source, closed, closed | {"status": "mounted"})
        wrong = closed | {"backing": closed["backing"] | {"inode": info.st_ino + 1}}
        with self.assertRaisesRegex(ValueError, "changed before retirement"):
            RETIRE(source, wrong, wrong)
        self.assertEqual(source.read_bytes(), b"test fixture")
        self.assertEqual(RETIRE(source, closed, closed)["status"], "retired")
        self.assertFalse(source.exists())
