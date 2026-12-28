from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.inventory import Host
from lurker_lab.common.transport.ssh import parse_identity
from lurker_lab.suites.coordinator import observe_host
from lurker_lab.common.checks.physical_mac import hardware_problem


class PhysicalMacTests(unittest.TestCase):
    def setUp(self):
        self.host = Host("macos", "qa-mac", {"work_root": "~/work"}, {}, 1, (), False)
        self.raw = (b"system\tDarwin\narch\tarm64\nrelease\t25.0\nuid\t501\nhome\t/Users/testing\n"
                    b"machine\tssh-key:test\nboot\tboot-id\nsudo\t/usr/bin/sudo\nsudo_uid\t0\n")
        self.identity = parse_identity(self.host, self.raw)

    def test_require_physical_model_and_negative_hypervisor_on_same_machine(self):
        transport = Mock()
        for model, flag, allowed in (("Macmini9,1", "0", True), ("Mac14,2", "0", True),
                                     ("VirtualMac2,1", "0", False), ("Mac14,2", "1", False),
                                     ("Mac14,2", "", False), ("", "0", False)):
            with self.subTest(model=model, flag=flag):
                transport.run.return_value.stdout = self.raw + f"model\t{model}\nhypervisor\t{flag}\n".encode()
                self.assertEqual(hardware_problem(transport, self.host, self.identity) is None, allowed)
        transport.run.return_value.stdout = self.raw.replace(b"ssh-key:test", b"ssh-key:other") + b"model\tMac14,2\nhypervisor\t0\n"
        self.assertIn("changed", hardware_problem(transport, self.host, self.identity))

    def test_vm_blocks_before_lock_or_transfer(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch("lurker_lab.suites.coordinator.SSH") as ssh,
              patch("lurker_lab.suites.coordinator.acquire_for_test") as acquire,
              patch("lurker_lab.suites.coordinator.transfer_file") as transfer):
            ssh.return_value.run.return_value.stdout = self.raw + b"model\tVirtualMac2,1\nhypervisor\t1\n"
            plan = {"schema": 3, "round": Path(directory).name, "hosts": [self.host.id],
                    "deadline": utc_text(utc_now() + timedelta(minutes=1))}
            result = observe_host(Path(directory), {"plan": plan}, self.host, self.identity, wait=True)
            self.assertEqual(result["status"], "blocked")
            self.assertFalse(result["lock_retained"])
            ssh.return_value.run.assert_called_once()
            acquire.assert_not_called()
            transfer.assert_not_called()
