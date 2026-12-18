import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.linux.linux_luks_refusal import observe_wrong_luks_passphrase
from lurker_lab.suites.linux.linux_luks_refusal_recipe import WRONG_OPEN_ASSERTIONS, linux_luks_refusal_recipe
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata


@unittest.skipIf(os.getuid() == 0, "requires a login user for the fixture claim")
class LuksCredentialRefusalControls(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name).resolve()
        image = self.root / "image"
        with image.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.truncate(536870912)
        recipe = linux_luks_refusal_recipe("debian")
        offset = next(index for index, item in enumerate(recipe["assertions"]) if item["id"] == WRONG_OPEN_ASSERTIONS[0])
        self.case = Mock(recipe=recipe, status="PASS", retained=[], work=self.root,
                         steps=recipe["assertions"][:offset])
        self.case.check.side_effect = self.check
        self.target = str(self.root / "mount")
        release = {"kernel_loops": 0, "process_references": 0}
        self.fixture = SimpleNamespace(case=self.case, uncertain=False, state={"status": "closed", "next_phase": 1},
            identity=SimpleNamespace(host_id="debian"), inputs=object(), environment={"TMPDIR": str(self.root)},
            owner={"host_id": "debian", "uid": os.getuid()},
            claim={"image": str(image), "mountpoint": self.target, "source_parent": str(self.root),
                   "source_parent_identity": mount_root_metadata(self.root.stat()), "source": storage_source_record(image.stat())})
        self.fixture.call = Mock(return_value={"state": self.fixture.state | {"release": release}})
        self.frontend = SimpleNamespace(last_dispatched="close-write", next_action=3, state={},
            lease_tools={"cli_sha256": "a" * 64, "helper_sha256": "b" * 64},
            command_argv=Mock(return_value=["/usr/lib/lurker/bin/lurker", "mount", "--method", "luks2", str(image), self.target]))
        module = "lurker_lab.suites.linux.linux_luks_refusal."
        self.digest = self.enterContext(patch(module + "storage_fixture_image_hash", return_value="a" * 64))
        self.enterContext(patch(module + "installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}))
        self.enterContext(patch(module + "no_private_sessions", return_value=True))
        self.case.private_terminal_operation.return_value = {"status": "completed", "protocol_valid": True,
            "argv": [], "exit": 1, "duration_ms": 1, "published_log": "logs/private.txt", "diagnostics": {"no-key": True}}

    def check(self, _name, passed, **_metadata):
        if not passed:
            raise CaseFailed()

    def run_refusal(self):
        observe_wrong_luks_passphrase(self.case, self.frontend, self.fixture, b"Allowed original fixture passphrase")

    def test_wrong_bytes_are_sent_only_to_the_original_observed_loop(self):
        self.run_refusal()
        call = self.case.private_terminal_operation.call_args
        self.assertEqual(call.args[-2:], (["linux-open"] * 3, [b"Bllowed original fixture passphrase"] * 3))
        self.assertTrue(call.kwargs["storage_context"]["wrong_passphrase"])
        self.assertEqual(call.kwargs["storage_context"]["source"], self.fixture.claim["source"])
        self.fixture.call.assert_called_once_with("verify-closed")
        self.assertFalse(self.fixture.uncertain)
        self.assertEqual([call.args[0] for call in self.case.check.call_args_list], list(WRONG_OPEN_ASSERTIONS))

    def test_explicit_luks1_wrong_passphrase_is_bound_to_the_closed_original(self):
        self.fixture.claim["luks_format"] = "luks1"
        with self.assertRaisesRegex(ValueError, "original closed native fixture"):
            self.run_refusal()
        self.case.private_terminal_operation.assert_not_called()

        recipe = linux_luks_refusal_recipe("debian", backend="luks1")
        self.case.recipe = recipe
        self.case.steps = recipe["assertions"][:len(self.case.steps)]
        self.frontend.command_argv.return_value[3] = "luks1"
        self.run_refusal()
        operation = self.case.private_terminal_operation.call_args
        self.assertEqual(operation.args[1][3], "luks1")
        self.assertEqual(operation.kwargs["storage_context"]["open_backend"], "luks1")
        self.assertEqual(operation.kwargs["storage_context"]["source"], self.fixture.claim["source"])
        self.fixture.call.assert_called_once_with("verify-closed")

    def test_changed_ciphertext_retains_original_fixture_for_investigation(self):
        self.digest.side_effect = ["a" * 64, "b" * 64]
        with self.assertRaises(CaseFailed):
            self.run_refusal()
        self.assertTrue(self.fixture.uncertain)
        self.assertEqual(self.case.check.call_args.args, ("wrong-open-ciphertext-unchanged", False))
