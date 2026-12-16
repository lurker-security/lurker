import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import atomic_json, json_bytes, read_json
from lurker_lab.suites.reports.baseline import freeze_baseline
from lurker_lab.suites.bundles import publish_manifest
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.collection import ingest
from lurker_lab.suites.frozen import freeze_archive
from lurker_lab.suites.reports.publication import publish_snapshot, replay_snapshot
from lurker_lab.suites.reports.rendering import report_template
from lurker_lab.suites.snapshots import exit_code
from test_frozen import frozen_inputs
from test_receipts import observations
from test_schema import key


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.freeze_hosts(["debian"], "round")
        self.missing = {"host": "debian", "manifest_sha256": None, "transfer": "missing", "reason": "no-host"}

    def freeze_hosts(self, hosts, name, *, baseline=None):
        self.root = Path(self.temporary.name) / name
        self.plan, inputs = frozen_inputs(report_template())
        row = self.plan["plan"][0]
        self.plan.update(hosts=hosts, plan=[dict(row, host=host, key=key(host=host)) for host in hosts])
        inputs["presentation.json"] = json_bytes(
            {"schema": 1, "kind": "pilot", "platforms": {host: host for host in hosts},
             "matrix": {host: ["outside the profile"] * 10 for host in hosts}, "limits": []})
        inputs["profiles.json"] = json_bytes({"schema": 1, "hosts": {host: {"id": host} for host in hosts}})
        if baseline is not None:
            inputs["baseline.json"] = json_bytes(baseline)
            self.plan["baseline_sha256"] = hashlib.sha256(inputs["baseline.json"]).hexdigest()
        self.frozen = freeze_archive(self.root, self.plan, inputs)

    def incoming_path(self, host_id='debian'):
        return self.root.parent / ("incoming-" + self.root.name + "-" + host_id)

    def native_input(self, host_id='debian', *, expected=0, observed=0, blocked_probe=None):
        incoming = self.incoming_path(host_id)
        if incoming.exists():
            return ingest(self.root, self.plan, self.frozen["plan_sha256"], host_id, incoming)
        incoming.mkdir(mode=0o700)
        host = {"schema": 1, "round": self.plan["round"], "host": host_id, "plan_sha256": self.frozen["plan_sha256"],
                "os": "Linux", "release": "13.8", "arch": "x86_64", "kernel": "6.12",
                "boot_ids": ["boot-id"], "login_uid": 1300, "started": self.plan["created"],
                "ended": self.plan["created"], "profile_sha256": "2" * 64, "setup_sha256": "3" * 64,
                "product_commit": self.plan["product_commit"], "suite_commit": self.plan["suite_commit"],
                "tools": [], "packages": [], "cleanup": "clean", "retained": []}
        value = observations()[3]
        planned = next(row for row in self.plan["plan"] if row["host"] == host_id)
        value.update(host=host_id, key=planned["key"], plan_sha256=self.frozen["plan_sha256"],
                     recipe_sha256=planned["recipe_sha256"])
        value["steps"][0].update(expected=expected, observed=observed)
        if expected != observed:
            value.update(status="FAIL", reason="assertion")
            value["steps"][0]["status"] = "FAIL"
        if blocked_probe is not None:
            name = f"evidence/{Path(case_path(value['key'])).stem}-blocked-probe.json"
            atomic_json(incoming / name, blocked_probe)
            value.update(status="BLOCKED", reason="setup", steps=[], started=None,
                         evidence=[name], cleanup="not-needed")
        atomic_json(incoming / "host.json", host)
        atomic_json(incoming / case_path(value["key"]), value)
        (incoming / "logs").mkdir()
        (incoming / "logs/compile.txt").write_text("native observation")
        publish_manifest(incoming, self.plan["round"], host_id, self.frozen["plan_sha256"])
        return ingest(self.root, self.plan, self.frozen["plan_sha256"], host_id, incoming)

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

    def test_changed_terminal_receipt_is_quarantined_and_original_snapshot_replays(self):
        accepted = self.native_input()
        original = publish_snapshot(self.root, [accepted], self.plan['created'])
        report = self.root / 'reports/1'
        before = {path: path.read_bytes() for path in report.rglob('*') if path.is_file()}
        name = case_path(key())
        incoming = self.incoming_path()
        original_bytes = (incoming / name).read_bytes()
        receipt = read_json(incoming / name)
        atomic_json(incoming / name, receipt | {'duration_ms': receipt['duration_ms'] + 1})
        changed = publish_manifest(incoming, self.plan['round'], 'debian', self.frozen['plan_sha256'])
        rejected = self.native_input()
        self.assertEqual(rejected, {'host': 'debian', 'reason': 'integrity', 'transfer': 'invalid',
                                   'manifest_sha256': changed.manifest_sha256})
        [event] = (self.root / 'quarantine/debian').glob('*/event.json')
        self.assertIn('changed terminal case evidence', read_json(event)['reason'])
        self.assertEqual(read_json(self.root / 'collection/debian.json'), accepted)
        stored = self.root / 'hosts/debian' / accepted['manifest_sha256'] / name
        self.assertEqual(stored.read_bytes(), original_bytes)
        latest = publish_snapshot(self.root, [rejected], self.plan['deadline'])
        self.assertEqual((latest['verdict'], latest['counts']['INVALID']), ('INCOMPLETE', 1))
        self.assertEqual(replay_snapshot(self.root, 1), original)
        self.assertEqual({path: path.read_bytes() for path in report.rglob('*') if path.is_file()}, before)

    def test_unexpected_report_files_and_unknown_scopes_are_rejected(self):
        publish_snapshot(self.root, [self.missing], self.plan["created"])
        with self.assertRaisesRegex(ValueError, "unknown report scope"):
            replay_snapshot(self.root, scope="other-host")
        (self.root / "reports/1/unplanned.html").write_text("extra")
        with self.assertRaisesRegex(ValueError, "snapshot outputs"):
            replay_snapshot(self.root)

    def test_eleven_host_round_keeps_missing_receipt_then_counts_late_transfer_once(self):
        hosts = sorted(HOST_IDS)
        self.freeze_hosts(hosts, "eleven")
        late_host = "netbsd"
        received = {host: self.native_input(host) for host in hosts if host != late_host}
        received[late_host] = dict(self.missing, host=late_host)
        first = publish_snapshot(self.root, [received[host] for host in hosts], self.plan["deadline"])
        self.assertEqual((first["counts"]["PASS"], first["counts"]["MISSING"], exit_code(first["verdict"])), (10, 1, 2))
        for host in hosts:
            counts = replay_snapshot(self.root, 1, scope=host)["counts"]
            self.assertEqual((counts["planned"], counts["PASS"], counts["MISSING"]),
                             (1, int(host != late_host), int(host == late_host)))
        first_report = (self.root / "reports/1/index.html").read_bytes()
        received[late_host] = self.native_input(late_host)
        self.assertEqual(received[late_host], self.native_input(late_host))
        second = publish_snapshot(self.root, [received[host] for host in hosts], self.plan["deadline"])
        self.assertEqual((second["counts"]["PASS"], second["counts"]["MISSING"], exit_code(second["verdict"])), (11, 0, 0))
        self.assertEqual(list((self.root / "hosts" / late_host).iterdir()),
                         [self.root / "hosts" / late_host / received[late_host]["manifest_sha256"]])
        self.assertEqual(replay_snapshot(self.root, 1), first)
        self.assertEqual(replay_snapshot(self.root, 2), second)
        self.assertEqual((self.root / "reports/1/index.html").read_bytes(), first_report)

    def test_changed_recipe_is_incomparable_and_baseline_replays_without_the_old_archive(self):
        old_root = self.root
        publish_snapshot(old_root, [self.native_input()], self.plan["deadline"])
        baseline = json_bytes(freeze_baseline(old_root / "reports/1/snapshot.json"))
        self.root = old_root.with_name("current")
        self.plan, inputs = frozen_inputs(report_template())
        for name in ("presentation.json", "profiles.json"):
            inputs[name] = (old_root / name).read_bytes()
        catalog = read_json(old_root / "catalog.json")
        recipe = next(iter(catalog["recipes"].values()))
        recipe["assertions"][0]["expected"] = 1
        recipe_digest = hashlib.sha256(json_bytes(recipe)).hexdigest()
        catalog["recipes"] = {recipe_digest: recipe}
        inputs["catalog.json"] = json_bytes(catalog)
        inputs["baseline.json"] = baseline
        self.plan["baseline_sha256"] = hashlib.sha256(baseline).hexdigest()
        self.plan["plan"][0]["recipe_sha256"] = recipe_digest
        self.frozen = freeze_archive(self.root, self.plan, inputs)
        current = publish_snapshot(self.root, [self.native_input(expected=1)], self.plan["deadline"])
        self.assertEqual(current["verdict"], "FAIL")
        view = self.root / "reports/1/index.html"
        rendered = view.read_bytes()
        self.assertIn(b"Incomparable: 1", rendered)
        self.assertNotIn(b"Regression: 1", rendered)
        old_root.rename(old_root.with_name("unavailable"))
        self.assertEqual(replay_snapshot(self.root), current)
        self.assertEqual(view.read_bytes(), rendered)

    def test_compatible_regression_and_recovery_use_the_host_report_scope(self):
        hosts = ['debian', 'ubuntu']
        self.freeze_hosts(hosts, 'old')
        publish_snapshot(self.root, [self.native_input('debian'), self.native_input('ubuntu', observed=1)], self.plan['deadline'])
        baseline = freeze_baseline(self.root / 'reports/1/snapshot.json')
        self.freeze_hosts(hosts, 'current', baseline=baseline)
        current = publish_snapshot(self.root, [self.native_input('debian', observed=1), self.native_input('ubuntu')], self.plan['deadline'])
        self.assertEqual(current['verdict'], 'FAIL')
        self.assertEqual((current['counts']['PASS'], current['counts']['FAIL']), (1, 1))
        report = self.root / 'reports/1'
        summary = (report / 'index.html').read_bytes()
        self.assertIn(b'Regression: 1', summary)
        self.assertIn(b'Recovered: 1', summary)
        for host, included, excluded in (('debian', b'Regression: 1', b'Recovered:'), ('ubuntu', b'Recovered: 1', b'Regression:')):
            with self.subTest(host=host):
                view = (report / 'hosts' / host / 'index.html').read_bytes()
                self.assertIn(included, view)
                self.assertNotIn(excluded, view)
                self.assertNotIn(b'Incomparable:', view)
                self.assertEqual(replay_snapshot(self.root, scope=host)['counts']['planned'], 1)


if __name__ == "__main__":
    unittest.main()
