from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.bundles import verify_bundle
from lurker_lab.suites.native_report import publish_host_report
from lurker_lab.suites.publication import replay_snapshot
import test_publication as fixtures


class NativeHostPublicationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PublicationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.native_input()
        self.facts = self.fixture.incoming_path()
        self.destination = self.fixture.root.parent / "transport"

    def test_native_views_replay_offline_and_the_outer_manifest_covers_the_reports(self):
        result = publish_host_report(self.fixture.root, "debian", self.facts, self.destination, self.fixture.plan["deadline"])
        self.assertEqual(result["results"]["verdict"], "PASS")
        bundle = verify_bundle(self.destination, self.fixture.plan["round"], "debian", self.fixture.frozen["plan_sha256"], result["manifest_sha256"])
        self.assertIn(result["report"], bundle.files)
        with patch("socket.create_connection", side_effect=AssertionError("native replay used the network")), \
             patch("subprocess.Popen", side_effect=AssertionError("native replay launched a process")):
            replayed = replay_snapshot(self.destination / "native" / self.fixture.plan["round"], scope="debian")
        self.assertEqual(replayed, result["results"])
        self.assertEqual(bundle.read("host.json"), (self.facts / "host.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "already exists"):
            publish_host_report(self.fixture.root, "debian", self.facts, self.destination, self.fixture.plan["deadline"])

    def test_changed_native_html_invalidates_the_whole_transfer(self):
        result = publish_host_report(self.fixture.root, "debian", self.facts, self.destination, self.fixture.plan["deadline"])
        report = self.destination / result["report"]
        report.write_bytes(report.read_bytes() + b"changed")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            verify_bundle(self.destination, self.fixture.plan["round"], "debian", self.fixture.frozen["plan_sha256"], result["manifest_sha256"])

    def test_native_snapshot_can_publish_when_target_clock_is_behind_round_start(self):
        result = publish_host_report(self.fixture.root, "debian", self.facts, self.destination,
                                     "2025-12-31T23:59:59.000Z")
        plan = self.fixture.plan
        self.assertEqual(result["results"]["cutoff"], plan["created"])
        native = self.destination / "native" / plan["round"]
        self.assertEqual(replay_snapshot(native, scope="debian"), result["results"])
        bundle = verify_bundle(self.destination, plan["round"], "debian", self.fixture.frozen["plan_sha256"],
                               result["manifest_sha256"])
        self.assertEqual(bundle.read("host.json"), (self.facts / "host.json").read_bytes())
