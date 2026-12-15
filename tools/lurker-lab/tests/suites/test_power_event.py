from dataclasses import replace
import hashlib
import unittest

from lurker_lab.common.records import json_bytes
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.campaigns.power_event import power_ticket, verify_cut


class PowerFixture:
    def setUp(self):
        self.before = Identity("debian", "Linux", "x86_64", "6", "debian", "13", 1000, "/home/test",
                               "assigned", "old", "/usr/bin/sudo")
        self.after = replace(self.before, boot="new")
        ready = {"status": "ready-for-abrupt-poweroff", "run": "first", "sha256": "a" * 64,
                 "durable": ["file-fsync", "rename-directory-fsync", "sqlite-FULL-WAL-commit"],
                 "sqlite_connection_open": True, "global_sync": False, "clean_unmount": False, "created_ns": 100}
        self.checkpoint = {"case_key": "case", "before": self.before.record(),
                           "request": {"pid": 4321, "round": "first", "ready": ready}}
        digest = hashlib.sha256(json_bytes(power_ticket(self.checkpoint))).hexdigest()
        self.event = {"ticket_sha256": digest, "event": "abrupt-power-off", "workload_alive": True, "cut_ns": 101}


class PowerEventTests(PowerFixture, unittest.TestCase):
    def test_requires_matching_event_and_new_boot(self):
        verify_cut(self.checkpoint, self.event, self.before, self.after)
        for after in (self.before, replace(self.after, machine="other"), replace(self.after, release="7")):
            with self.assertRaises(ValueError):
                verify_cut(self.checkpoint, self.event, self.before, after)
        for change in ({"event": "reboot"}, {"cut_ns": 100}, {"cut_ns": 901 * 10**9},
                       {"workload_alive": False}, {"status": "PASS"}):
            with self.assertRaises(ValueError):
                verify_cut(self.checkpoint, self.event | change, self.before, self.after)

    def test_cannot_reuse_event_or_accept_closed_database(self):
        ready = self.checkpoint["request"]["ready"]
        ready["sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            verify_cut(self.checkpoint, self.event, self.before, self.after)
        ready["sqlite_connection_open"] = False
        with self.assertRaises(ValueError):
            power_ticket(self.checkpoint)
