import fcntl
import os
from pathlib import Path
from threading import Timer
import unittest
from unittest.mock import patch

from lurker_lab.suites.bundles import verify_bundle
from lurker_lab.suites.reports.native_report import publish_host_report
from lurker_lab.suites.reports.publication import replay_snapshot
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

    def test_private_snapshot_waits_for_the_last_copy_of_its_ingest_descriptor(self):
        from lurker_lab.suites.collection import ingest

        # Simulate a different fixture thread forking a child during ingest.
        # The kernel keeps the lock until the inherited descriptor is closed at exec.
        def delayed_ingest(*args):
            original = fcntl.flock
            copies = []

            def duplicate(fd, flags):
                original(fd, flags)
                copies.append(os.dup(fd))

            with patch.object(fcntl, "flock", duplicate):
                result = ingest(*args)
            for fd in copies:
                timer = Timer(0.1, os.close, args=(fd,))
                timer.start()
                self.addCleanup(timer.join)
            self.assertTrue(copies)
            return result

        with patch("lurker_lab.suites.reports.native_report.ingest", delayed_ingest):
            result = publish_host_report(self.fixture.root, "debian", self.facts, self.destination,
                                         self.fixture.plan["deadline"])
        self.assertEqual(result["results"]["verdict"], "PASS")

    def test_worker_renders_only_its_own_host_even_in_an_eleven_host_round(self):
        from lurker_lab.common.inventory import HOST_IDS
        self.fixture.freeze_hosts(sorted(HOST_IDS), "all-hosts")
        self.fixture.native_input()
        result = publish_host_report(self.fixture.root, "debian", self.fixture.incoming_path(),
                                     self.destination, self.fixture.plan["deadline"])
        root = self.destination / "native" / self.fixture.plan["round"]
        reports = root / "reports/1"
        self.assertFalse((reports / "index.html").exists())
        self.assertEqual([path.name for path in (reports / "hosts").iterdir()], ["debian"])
        self.assertEqual(replay_snapshot(root, scope="debian"), result["results"])
        with self.assertRaisesRegex(ValueError, "unknown report scope"):
            replay_snapshot(root, scope="ubuntu")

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
