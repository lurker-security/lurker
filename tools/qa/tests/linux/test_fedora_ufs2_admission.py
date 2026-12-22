from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.fedora_ufs2_admission import admit_fedora_ufs2
from lurker_lab.suites.linux.linux_ufs_module import DRIVER_CAPABILITY
from lurker_lab.suites.linux.fedora_ufs2_recipe import fedora_ufs2_recipe


class FedoraUfs2AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.case = Mock(recipe=fedora_ufs2_recipe(), retained=[])
        self.case.block.side_effect = RuntimeError("blocked")
        self.driver = {
            "role": "linux-ufs2",
            "path": "/usr/local/bin/fuse-ufs",
            "manifest": "/srv/build/lurker/protected/linux-ufs2/fixture/.installation.json",
            "artifact": "a" * 64,
            "sha256": "b" * 64,
        }
        self.inputs = SimpleNamespace(native_providers={DRIVER_CAPABILITY: {"installation": self.driver}})
        self.identity = SimpleNamespace(host_id="fedora", distribution="fedora", system="Linux")
        self.state = {"package_transaction": {"kind": "rpm"}, "installed": {"sha256": "c" * 64}}
        self.command = {"status": "completed", "argv": ["probe"], "exit": 0,
                        "duration_ms": 2, "published_log": "logs/probe.txt"}
        self.observed = {
            "stage": "installed", "initial_restored": False, "sha256": "c" * 64,
            "files": {"bytes_match": True, "admin_owned": True},
        }
        module = "lurker_lab.suites.linux.fedora_ufs2_admission."
        self.probe = self.enterContext(patch(module + "native_action", return_value=(self.command, self.observed, 0)))
        self.installation = self.enterContext(patch(
            "lurker_lab.suites.linux.linux_ufs_module.observe_installation", return_value=dict(self.driver),
        ))

    def test_returns_only_the_digest_of_the_corrected_driver_bound_to_setup(self):
        self.assertEqual(admit_fedora_ufs2(self.case, self.inputs, self.identity, self.state), "b" * 64)
        self.probe.assert_called_once_with(self.case, self.inputs, self.identity, self.state, "probe")
        self.installation.assert_called_once_with("linux-ufs2", "fuse-ufs")
        self.assertEqual([call.args for call in self.case.check.call_args_list],
                         [("installed-rpm-match", True), ("corrected-ufs2-driver-match", True)])

    def test_changed_driver_blocks_before_creating_storage(self):
        self.installation.return_value["sha256"] = "d" * 64
        with self.assertRaisesRegex(RuntimeError, "blocked"):
            admit_fedora_ufs2(self.case, self.inputs, self.identity, self.state)
        self.case.block.assert_called_once_with(
            "setup", {"capability": DRIVER_CAPABILITY, "problem": "corrected driver changed since preflight"})
        self.case.add_evidence.assert_not_called()

    def test_wrong_candidate_digest_fails_before_admitting_the_driver(self):
        self.observed["sha256"] = "e" * 64
        self.case.check.side_effect = RuntimeError("assertion failed")
        with self.assertRaisesRegex(RuntimeError, "assertion failed"):
            admit_fedora_ufs2(self.case, self.inputs, self.identity, self.state)
        self.assertEqual(self.case.check.call_args.args, ("installed-rpm-match", False))
        self.installation.assert_not_called()

    def test_refuses_a_foreign_host_before_querying_package_state(self):
        self.identity.host_id = "opensuse"
        with self.assertRaisesRegex(ValueError, "assigned native RPM case"):
            admit_fedora_ufs2(self.case, self.inputs, self.identity, self.state)
        self.probe.assert_not_called()
