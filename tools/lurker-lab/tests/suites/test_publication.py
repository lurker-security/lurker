from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, json_bytes, read_json
from lurker_lab.suites.bundles import publish_manifest
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.collection import ingest
from lurker_lab.suites.frozen import freeze_archive
from lurker_lab.suites.publication import publish_snapshot, replay_snapshot
from lurker_lab.suites.rendering import report_template
from test_frozen import frozen_inputs
from test_receipts import observations


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "round"
        self.plan, inputs = frozen_inputs(report_template())
        inputs["presentation.json"] = json_bytes(
            {"schema": 1, "kind": "pilot", "platforms": {"debian": "Linux x86_64"},
             "matrix": {"debian": ["outside the profile"] * 10}, "limits": []})
        self.frozen = freeze_archive(self.root, self.plan, inputs)
        self.missing = {"host": "debian", "manifest_sha256": None, "transfer": "missing", "reason": "no-host"}

    def native_input(self):
        incoming = self.root.parent / "incoming"
        incoming.mkdir(mode=0o700)
        host = {"schema": 1, "round": self.plan["round"], "host": "debian", "plan_sha256": self.frozen["plan_sha256"],
                "os": "Linux", "release": "13.8", "arch": "x86_64", "kernel": "6.12",
                "boot_ids": ["boot-id"], "login_uid": 1300, "started": self.plan["created"],
                "ended": self.plan["created"], "profile_sha256": "2" * 64, "setup_sha256": "3" * 64,
                "product_commit": self.plan["product_commit"], "suite_commit": self.plan["suite_commit"],
                "tools": [], "packages": [], "cleanup": "clean", "retained": []}
        value = observations()[3]
        value.update(plan_sha256=self.frozen["plan_sha256"], recipe_sha256=self.plan["plan"][0]["recipe_sha256"])
        value["steps"][0].update(expected=0, observed=0)
        atomic_json(incoming / "host.json", host)
        atomic_json(incoming / case_path(value["key"]), value)
        (incoming / "logs").mkdir()
        (incoming / "logs/compile.txt").write_text("native observation")
        publish_manifest(incoming, self.plan["round"], "debian", self.frozen["plan_sha256"])
        return ingest(self.root, self.plan, self.frozen["plan_sha256"], "debian", incoming)

    def test_late_evidence_creates_a_new_snapshot_without_rewriting_the_first(self):
        first = publish_snapshot(self.root, [self.missing], self.plan["created"])
        first_bytes = (self.root / "reports/1/index.html").read_bytes()
        accepted = self.native_input()
        second = publish_snapshot(self.root, [accepted], self.plan["deadline"])
        self.assertEqual((first["revision"], first["verdict"]), (1, "INCOMPLETE"))
        self.assertEqual((second["revision"], second["verdict"]), (2, "PASS"))
        with patch("socket.create_connection", side_effect=AssertionError("network used during replay")), \
             patch("subprocess.Popen", side_effect=AssertionError("process used during replay")):
            self.assertEqual(replay_snapshot(self.root, 1), first)
            self.assertEqual(replay_snapshot(self.root), second)
            self.assertEqual(replay_snapshot(self.root, scope="debian")["counts"], second["counts"])
        self.assertEqual((self.root / "reports/1/index.html").read_bytes(), first_bytes)
        self.assertIn(b"Cases executed", (self.root / "reports/2/index.html").read_bytes())
        self.assertIn(b"native observation", (self.root / "reports/2/detail.html").read_bytes())

    def test_changed_report_or_changed_verified_input_fails_replay(self):
        accepted = self.native_input()
        publish_snapshot(self.root, [accepted], self.plan["deadline"])
        results = self.root / "reports/1/results.json"
        original = results.read_bytes()
        claimed = read_json(results)
        claimed["counts"]["PASS"] = 99
        atomic_json(results, claimed)
        with self.assertRaisesRegex(ValueError, "offline replay differs"):
            replay_snapshot(self.root)
        results.write_bytes(original)
        cache = self.root / "hosts/debian" / accepted["manifest_sha256"]
        (cache / "logs/compile.txt").write_text("changed input")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            replay_snapshot(self.root)
        self.assertEqual(results.read_bytes(), original)

    def test_unexpected_report_files_and_unknown_scopes_are_rejected(self):
        publish_snapshot(self.root, [self.missing], self.plan["created"])
        with self.assertRaisesRegex(ValueError, "unknown report scope"):
            replay_snapshot(self.root, scope="other-host")
        (self.root / "reports/1/unplanned.html").write_text("extra")
        with self.assertRaisesRegex(ValueError, "snapshot outputs"):
            replay_snapshot(self.root)


if __name__ == "__main__":
    unittest.main()
