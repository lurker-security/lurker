"""Verify FreeBSD shutdown admission and watchdog evidence."""

from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "test-freebsd-shutdown-cohort.py"
NATIVE = runpy.run_path(str(SCRIPT))
CONFIGURE = NATIVE["configured_cohort"]
BUDGET = NATIVE["measured_budget"]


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
