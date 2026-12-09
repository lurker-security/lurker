"""Verify FreeBSD shutdown admission and watchdog evidence."""

from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "test-freebsd-shutdown-cohort.py"
NATIVE = runpy.run_path(str(SCRIPT))
CONFIGURE = NATIVE["configured_cohort"]
BUDGET = NATIVE["measured_budget"]
MEASURE = NATIVE["measure_cohort"]


def root_table():
    return "/dev/gpt/rootfs / ufs rw 1 1\n"


class FreeBSDShutdownCohortTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.service = Path(directory) / "lurker_shutdown"
        self.service.write_text("# KEYWORD: shutdown\n")
        self.service.chmod(0o755)
        self.target = Path("/var/db/lurker-lab/freebsd-shutdown/mount point")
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
        config = CONFIGURE("root", self.target, self.query)
        self.assertEqual((config["status"], config["account"], config["mountpoint"], config["watchdog_seconds"],
                          config["shutdown_order_index"]), ("configured", "root", str(self.target), 90, 0))
        self.assertEqual(len(config["cohort_sha256"]), 64)
        self.assertEqual(len(config["service_sha256"]), 64)

    def test_refuses_a_disabled_unordered_or_different_cohort(self):
        for command, response in ((("/usr/sbin/service", "-e"), ""),
                                  (("/sbin/rcorder", "-k", "shutdown"), ""),
                                  (("/usr/sbin/service", "lurker_shutdown", "oneplan"), "root\t/another\n"),
                                  (("/usr/sbin/sysrc", "-n", "rcshutdown_timeout"), "0\n")):
            with self.subTest(command=command), patch.dict(self.commands, {command: response}):
                with self.assertRaises(ValueError):
                    CONFIGURE("root", self.target, self.query)

    def test_budget_requires_a_matching_successful_close_and_positive_time_left(self):
        config = CONFIGURE("root", self.target, self.query)
        result = {"boot": config["boot"], "cohort_sha256": config["cohort_sha256"],
                  "status": "completed", "exit": 0, "elapsed_ms": 12900}
        self.assertEqual(BUDGET(config, result)["watchdog_remaining_ms"], 77100)
        for change in ({"elapsed_ms": 90000}, {"exit": 1}, {"boot": "another"}, {"cohort_sha256": "0" * 64}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                BUDGET(config, result | change)
        with self.assertRaisesRegex(ValueError, "JSON object"):
            BUDGET(config, [])

    def test_rehearsal_accepts_only_the_owned_geli_mount_and_released_provider(self):
        root = self.service.parent
        target = root / "mount point"
        target.mkdir(mode=0o700)
        provider = "/dev/md9999.eli"
        escaped_target = str(target).replace(" ", "\\040")
        mounted = root_table() + f"{provider} {escaped_target} fusefs rw 0 0\n"
        calls = []

        def query(argv, *, diagnostics=False, timeout=30):
            calls.append(argv)
            if argv == ["/sbin/mount", "-p"]:
                return root_table() if ["/usr/sbin/service", "lurker_shutdown", "onestop"] in calls else mounted
            if argv == ["/usr/sbin/service", "lurker_shutdown", "onestop"]:
                self.assertEqual(timeout, 90)
                return "Closed native BSD container.\n"
            return self.query(argv, diagnostics=diagnostics)

        command = ("/usr/sbin/service", "lurker_shutdown", "oneplan")
        with (patch.dict(MEASURE.__globals__, {"FIXTURE": root, "administrator_path": Mock()}),
              patch.dict(self.commands, {command: "root\t" + str(target) + "\n"}),
              patch("time.monotonic_ns", side_effect=(0, 12345000000)), patch("os.path.lexists", return_value=False)):
            result = MEASURE("root", target, query)
        self.assertEqual(result["rehearsal"]["closed_provider"], provider)
        self.assertEqual(result["measured_close_ms"], 12345)
        self.assertEqual(calls.count(["/usr/sbin/service", "lurker_shutdown", "onestop"]), 1)

    def test_rehearsal_refuses_an_unassigned_mountpoint_before_query(self):
        query = Mock()
        with self.assertRaisesRegex(ValueError, "assigned shutdown fixture"):
            MEASURE("root", Path("/another/mountpoint"), query)
        query.assert_not_called()
