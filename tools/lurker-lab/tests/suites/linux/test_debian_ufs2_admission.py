from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.debian_ufs2_admission import admit_debian_ufs2
from lurker_lab.suites.linux.debian_ufs2_recipe import debian_ufs2_recipe


class DebianUfs2AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.case = Mock(recipe=debian_ufs2_recipe(), retained=[])
        self.inputs = object()
        self.identity = SimpleNamespace(system="Linux", distribution="debian", host_id="debian")
        self.state = {
            "candidate": {"sha256": "a" * 64, "files": {}, "version": "1.0", "architecture": "amd64"},
            "installed": {"sha256": "a" * 64, "files": {}},
            "package_transaction": {"id": "d" * 32, "restored": False},
        }
        self.command = {"status": "completed", "argv": [], "exit": 0, "duration_ms": 1, "published_log": None}
        self.observation = {
            "action": "probe", "transaction": "d" * 32,
            "candidate_processes": [], "files": {"bytes_match": True, "admin_owned": True},
            "registration": {"exit": 0, "stdout": "ii \t1.0\tamd64\n", "stderr": ""},
        }
        module = "lurker_lab.suites.linux.debian_ufs2_admission."
        self.native = self.enterContext(patch(module + "native_action", return_value=(self.command, self.observation, None)))
        self.driver = self.enterContext(patch(module + "admit_corrected_ufs2_driver", return_value="b" * 64))

    def test_observes_the_installed_deb_and_reuses_corrected_driver_admission(self):
        self.assertEqual(admit_debian_ufs2(self.case, self.inputs, self.identity, self.state), "b" * 64)
        self.native.assert_called_once_with(self.case, self.inputs, self.identity, self.state, "probe")
        self.driver.assert_called_once_with(self.case, self.inputs)
        self.assertEqual(self.case.check.call_args.args, ("installed-deb-match", True))

    def test_registration_must_match_the_candidate_version_and_architecture(self):
        self.observation["registration"]["stdout"] = "ii \t2.0\tarm64\n"
        self.case.check.side_effect = ValueError("assertion failed")
        with self.assertRaisesRegex(ValueError, "assertion failed"):
            admit_debian_ufs2(self.case, self.inputs, self.identity, self.state)
        self.assertEqual(self.case.check.call_args.args, ("installed-deb-match", False))
        self.driver.assert_not_called()

    def test_installed_candidate_uses_read_only_deb_registration(self):
        self.state.pop("package_transaction")
        self.state["verified_installation_lock"] = {"token": "current"}
        self.inputs = SimpleNamespace(source="/tmp/suite", environment={})
        self.case.operation.return_value = self.command | {"log": "query.log"}
        module = "lurker_lab.suites.linux.debian_ufs2_admission."
        with (patch(module + "installed_package_unchanged", return_value=self.observation["files"]),
              patch(module + "Path", return_value=Mock(read_text=lambda: self.observation["registration"]["stdout"]))):
            self.assertEqual(admit_debian_ufs2(self.case, self.inputs, self.identity, self.state), "b" * 64)
        self.native.assert_not_called()
        self.assertEqual(self.case.check.call_args.args, ("installed-deb-match", True))

    def test_probe_must_belong_to_the_current_package_transaction(self):
        self.observation["transaction"] = "e" * 32
        self.case.check.side_effect = ValueError("assertion failed")
        with self.assertRaisesRegex(ValueError, "assertion failed"):
            admit_debian_ufs2(self.case, self.inputs, self.identity, self.state)
        self.assertEqual(self.case.check.call_args.args, ("installed-deb-match", False))
        self.driver.assert_not_called()
