from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.guest_reboot import owner_record
from lurker_lab.suites.campaigns import power_observer as observer
from campaigns.test_power_event import PowerFixture


class ObserverTests(PowerFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.host = SimpleNamespace(id="debian", allow_reboot=True, allow_hardware_stress_tests=True)
        self.local = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.request = {"identity": self.before.record(), "round": "first", "token": "a"*64}
        self.identify = self.enterContext(patch.object(observer, "identify"))
        self.identify.side_effect = [self.before, self.after]
        self.lock = self.enterContext(patch.object(observer, "HostLock")).return_value
        self.lock.inspect.return_value = owner_record(self.before, self.request["token"], "first")
        self.enterContext(patch.object(observer.time, "time_ns", return_value=100))

    def observe(self):
        return observer.observe_power_cut(None, self.host, self.request, self.checkpoint, self.local)

    def test_unexplained_boot_blocks(self):
        self.assertEqual(self.observe()["status"], "BLOCKED")

    def test_disabled_stress_no_ticket(self):
        self.host.allow_hardware_stress_tests = False
        with self.assertRaisesRegex(ValueError, "allow_hardware_stress_tests"):
            self.observe()
        self.assertEqual(list(self.local.iterdir()), [])

    def test_no_mac_ticket(self):
        self.host.id = "macos"
        with self.assertRaises(ValueError):
            self.observe()
        self.assertEqual(list(self.local.iterdir()), [])

    def test_single_ticket_survives_lost_contact(self):
        def after_cut(delay):
            self.assertTrue((self.local / "power-ready.json").is_file())
            atomic_json(self.local / "power-event.json", self.event)

        self.identify.side_effect = [self.before, OSError("lost SSH"), self.after]
        with patch.object(observer.time, "sleep") as sleep:
            sleep.side_effect = after_cut
            result = self.observe()
        sleep.assert_called_once_with(30)
        self.assertEqual(result["event"], self.event)
        self.identify.side_effect = [replace(self.after, machine="other")]
        with self.assertRaises(ValueError):
            self.observe()
