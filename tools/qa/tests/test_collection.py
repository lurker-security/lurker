import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, read_json, sync_directory
from lurker_lab.suites.bundles import publish_manifest, verify_bundle
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.collection import collection_lock, ingest
from test_receipts import observations
from test_schema import key


class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.archive = self.root / "round"
        self.incoming = self.root / "incoming"
        self.incoming.mkdir(mode=0o700)
        self.plan, row, _, self.value = observations()
        second = copy.deepcopy(row)
        second.update(key=key("B02"), id="B02")
        self.plan["plan"].append(second)
        self.host = {"schema": 1, "round": self.plan["round"], "host": "debian", "plan_sha256": "1" * 64,
                     "os": "Linux", "release": "13.8", "arch": "x86_64", "kernel": "6.12",
                     "boot_ids": ["boot-id"], "login_uid": 1300, "started": self.plan["created"],
                     "ended": self.plan["created"], "profile_sha256": "2" * 64, "setup_sha256": "3" * 64,
                     "product_commit": self.plan["product_commit"], "suite_commit": self.plan["suite_commit"],
                     "tools": [], "packages": [], "cleanup": "clean", "retained": []}
        atomic_json(self.incoming / "host.json", self.host)
        atomic_json(self.incoming / case_path(row["key"]), self.value)
        (self.incoming / "logs").mkdir()
        (self.incoming / "logs/compile.txt").write_text("closed native log")

    def collect(self):
        publish_manifest(self.incoming, self.plan["round"], "debian", "1" * 64)
        return ingest(self.archive, self.plan, "1" * 64, "debian", self.incoming)

    def test_repeated_collection_and_additive_receipts_preserve_prior_bundle(self):
        first = self.collect()
        self.assertEqual(first["transfer"], "verified")
        self.assertEqual(self.collect(), first)
        atomic_json(self.incoming / case_path(key("B02")), dict(self.value, key=key("B02")))
        second = self.collect()
        self.assertEqual(second["transfer"], "verified")
        self.assertNotEqual(first["manifest_sha256"], second["manifest_sha256"])
        previous = verify_bundle(self.archive / "hosts/debian" / first["manifest_sha256"],
                                 self.plan["round"], "debian", "1" * 64, first["manifest_sha256"])
        self.assertNotIn(case_path(key("B02")), previous.files)
        self.assertEqual(read_json(self.archive / "collection/debian.json"), second)

    def test_private_bundle_directories_are_synced_once_before_publication(self):
        nested = self.incoming / "evidence" / "nested"
        nested.mkdir(parents=True)
        (nested / "first.txt").write_text("first observation")
        (nested / "second.txt").write_text("second observation")
        publish_manifest(self.incoming, self.plan["round"], "debian", "1" * 64)
        with (patch("lurker_lab.suites.collection.sync_directory", wraps=sync_directory) as staged,
              patch("lurker_lab.common.records.sync_directory", wraps=sync_directory) as standalone):
            result = ingest(self.archive, self.plan, "1" * 64, "debian", self.incoming)
        self.assertEqual(result["transfer"], "verified")
        paths = [args[0] for args, _ in staged.call_args_list]
        parent = self.archive / "hosts/debian"
        stage = paths[-2]
        self.assertEqual(paths, [stage / "evidence/nested", stage / "cases", stage / "evidence",
                                 stage / "logs", stage, parent])
        standalone.assert_called_once_with(self.archive / "collection")

    def test_changed_receipt_log_or_native_identity_is_quarantined(self):
        for change in ("receipt", "log", "identity"):
            first = self.collect()
            if change == "receipt":
                atomic_json(self.incoming / case_path(key()), dict(self.value, duration_ms=10))
            elif change == "log":
                (self.incoming / "logs/compile.txt").write_text("rewritten native log")
            else:
                atomic_json(self.incoming / "host.json", dict(self.host, login_uid=1401))
            with self.subTest(change=change):
                result = self.collect()
                self.assertEqual(result["transfer"], "invalid")
                self.assertEqual(read_json(self.archive / "collection/debian.json"), first)
            atomic_json(self.incoming / case_path(key()), self.value)
            (self.incoming / "logs/compile.txt").write_text("closed native log")
            atomic_json(self.incoming / "host.json", self.host)
        self.assertEqual(len(list((self.archive / "quarantine/debian").glob("*/event.json"))), 3)

    def test_corrupt_transfer_and_unplanned_case_get_no_accepted_pointer(self):
        publish_manifest(self.incoming, self.plan["round"], "debian", "1" * 64)
        (self.incoming / "logs/compile.txt").write_text("corrupt transfer")
        result = ingest(self.archive, self.plan, "1" * 64, "debian", self.incoming)
        self.assertEqual(result["transfer"], "invalid")
        self.assertFalse((self.archive / "collection/debian.json").exists())
        retained = list((self.archive / "quarantine/debian").glob("*/unverified/logs/compile.txt"))
        self.assertEqual(len(retained), 1)
        self.assertEqual(retained[0].read_text(), "corrupt transfer")
        atomic_json(self.incoming / case_path(key("B03")), dict(self.value, key=key("B03")))
        self.assertEqual(self.collect()["transfer"], "invalid")
        self.assertFalse((self.archive / "collection/debian.json").exists())

    def test_coordinator_lock_has_process_lifetime_and_is_never_reset(self):
        with collection_lock(self.archive):
            with self.assertRaisesRegex(ValueError, "another coordinator"):
                with collection_lock(self.archive):
                    self.fail("concurrent collector acquired an active lock")
        with collection_lock(self.archive):
            self.assertTrue((self.archive / ".collector.lock").is_file())


if __name__ == "__main__":
    unittest.main()
