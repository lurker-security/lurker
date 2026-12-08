import hashlib
from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.suites.handoff import local_handoff, planned_handoff, validate_handoff


def setup_receipt():
    lock = {"schema": 1, "packages": {"native-tool": "1.0"}}
    return {"schema": 1, "action": "apply", "host_id": "debian", "identity": {"host_id": "debian"},
            "profile_sha256": "a" * 64, "dependency_lock": lock, "dependency_lock_sha256": hashlib.sha256(json_bytes(lock)).hexdigest(),
            "status": "blocked", "capabilities": [{"id": "crypto.cms.pq", "status": "blocked"}, {"id": "tool.cargo", "status": "ready"}],
            "environment": {"PATH": "/usr/bin:/bin"}, "toolchains": {"tools": {name: "/usr/bin/" + name for name in ("python", "git", "cargo", "rustc")}}}


class SetupHandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def store(self, operation, receipt):
        atomic_json(self.root / "setup" / operation / "hosts/debian/receipt.json", receipt)

    def test_optional_capability_blocks_do_not_cancel_the_frozen_build_environment(self):
        self.store("001", setup_receipt())
        value = local_handoff(self.root, "debian", "a" * 64)
        self.assertEqual(value["status"], "available")
        self.assertEqual(value["receipt"]["status"], "blocked")
        self.assertEqual(value["receipt"]["capabilities"][0]["status"], "blocked")
        validate_handoff(value, "debian", "a" * 64)

    def test_a_verify_receipt_does_not_replace_the_applied_environment(self):
        original = setup_receipt()
        self.store("001", original)
        verified = setup_receipt() | {"action": "verify", "status": "ready"}
        self.store("002", verified)
        self.assertEqual(local_handoff(self.root, "debian", "a" * 64)["receipt"], original)

    def test_missing_compiler_keeps_the_handoff_available_for_independent_cases(self):
        receipt = setup_receipt()
        receipt["toolchains"]["tools"].pop("cargo")
        receipt["toolchains"]["tools"].pop("rustc")
        self.store("001", receipt)
        self.assertEqual(local_handoff(self.root, "debian", "a" * 64)["status"], "available")

    def test_missing_setup_is_explicit_and_a_changed_new_apply_cannot_use_an_old_one(self):
        self.assertEqual(local_handoff(self.root, "debian", "a" * 64)["status"], "unavailable")
        self.store("001", setup_receipt())
        self.store("002", setup_receipt() | {"profile_sha256": "b" * 64})
        with self.assertRaisesRegex(ValueError, "different host profile"):
            local_handoff(self.root, "debian", "a" * 64)

    def test_receipt_and_dependency_locks_are_independently_bound(self):
        self.store("001", setup_receipt())
        value = local_handoff(self.root, "debian", "a" * 64)
        value["receipt"]["dependency_lock"]["packages"]["native-tool"] = "2.0"
        with self.assertRaisesRegex(ValueError, "receipt digest"):
            validate_handoff(value, "debian", "a" * 64)
        value["sha256"] = hashlib.sha256(json_bytes(value["receipt"])).hexdigest()
        with self.assertRaisesRegex(ValueError, "dependency lock changed"):
            validate_handoff(value, "debian", "a" * 64)

    def test_planning_marks_an_invalid_latest_apply_unavailable_without_using_the_older_receipt(self):
        self.store("001", setup_receipt())
        self.store("002", setup_receipt() | {"profile_sha256": "b" * 64})
        value = planned_handoff(self.root, "debian", "a" * 64)
        self.assertEqual(value, {"schema": 1, "host": "debian", "status": "unavailable", "receipt": None,
                                 "sha256": None, "problem": "apply-receipt-invalid"})
        validate_handoff(value, "debian", "a" * 64)
        with self.assertRaisesRegex(ValueError, "different host profile"):
            local_handoff(self.root, "debian", "a" * 64)

    def test_malformed_latest_receipt_cannot_abort_other_hosts_or_select_an_older_apply(self):
        self.store("001", setup_receipt())
        latest = self.root / "setup/002/hosts/debian/receipt.json"
        latest.parent.mkdir(parents=True)
        for content in (b"[", b"[]", b"{\"action\":\"apply\"}"):
            latest.write_bytes(content)
            with self.subTest(content=content):
                value = planned_handoff(self.root, "debian", "a" * 64)
                self.assertEqual(value["problem"], "apply-receipt-invalid")
                self.assertIsNone(value["receipt"])
