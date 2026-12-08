from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.coordinator import collect_host, collect_round, observe_host, prepare_transfer, run_pilot
from lurker_lab.suites.collection import collection_lock
import test_worker as fixtures


class DurableCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.NativeWorkerControlTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.archive
        self.site = self.fixture.fixture.site
        self.host = self.site.hosts["debian"]
        self.identity = self.fixture.identity
        self.frozen = self.fixture.frozen

    def transfer(self, transport, python, path, remote_root):
        return str(Path(remote_root) / (sha256_file(path) + Path(path).suffix))

    def test_file_command_freezes_once_then_waits_for_the_same_round_report(self):
        from contextlib import redirect_stdout
        import io
        with patch("lurker_lab.suites.coordinator.prepare_pilot", return_value=self.root) as prepare, \
             patch("lurker_lab.suites.coordinator.prepare_transfer") as transfer, \
             patch("lurker_lab.suites.coordinator.collect_round", return_value={"revision": 1}) as collect, \
             redirect_stdout(io.StringIO()) as output:
            result = run_pilot(self.site, self.fixture.fixture.source, "candidate", "debian", suite="file")
        prepare.assert_called_once_with(self.site, self.fixture.fixture.source, "candidate", "debian", suite="file")
        transfer.assert_called_once_with(self.root)
        collect.assert_called_once_with(self.root, self.site, wait=True)
        self.assertEqual(result, {"revision": 1})
        self.assertIn("qualification_round=" + self.root.name, output.getvalue())
        self.assertIn(str(self.root / "reports/1/index.html"), output.getvalue())

    def start(self):
        def observation(*args):
            return {"status": "absent"} if args[4] == "observe" else {"status": "running"}
        with patch("lurker_lab.suites.coordinator.HostLock"), \
             patch("lurker_lab.suites.coordinator.resolve", return_value={"python": self.fixture.runtime["python"]}), \
             patch("lurker_lab.suites.coordinator.transfer_file", side_effect=self.transfer), \
             patch("lurker_lab.suites.coordinator.remote_job", side_effect=observation):
            return observe_host(self.root, self.site, self.host, self.identity, wait=False)

    def test_reconnection_reuses_the_original_request_without_a_second_launch(self):
        observations = [{"status": "absent"}, {"status": "running"}, RuntimeError("controlled SSH loss"), {"status": "running"}]
        with patch("lurker_lab.suites.coordinator.HostLock") as lock, \
             patch("lurker_lab.suites.coordinator.resolve", return_value={"python": self.fixture.runtime["python"]}), \
             patch("lurker_lab.suites.coordinator.transfer_file", side_effect=self.transfer) as transfer, \
             patch("lurker_lab.suites.coordinator.remote_job", side_effect=observations) as job:
            first = observe_host(self.root, self.site, self.host, self.identity, wait=False)
            request = (self.root / "launch/debian/request.json").read_bytes()
            interrupted = observe_host(self.root, self.site, self.host, self.identity, wait=False)
            resumed = observe_host(self.root, self.site, self.host, self.identity, wait=False)
        self.assertEqual((first["status"], interrupted["status"], resumed["status"]), ("running", "unavailable", "running"))
        self.assertTrue(interrupted["lock_retained"])
        self.assertEqual((self.root / "launch/debian/request.json").read_bytes(), request)
        self.assertEqual(sum(call.args[4] == "launch" for call in job.call_args_list), 1)
        self.assertEqual(transfer.call_count, 3)
        lock.return_value.acquire.assert_called_once()

    def test_prepared_transfer_cannot_silently_change_between_dispatch_attempts(self):
        record = prepare_transfer(self.root)
        self.assertEqual(prepare_transfer(self.root), record)
        path = self.root / "launch/inputs.tar.gz"
        path.write_bytes(path.read_bytes() + b"changed transfer")
        with self.assertRaisesRegex(ValueError, "changed after preparation"):
            prepare_transfer(self.root)

    def test_failure_before_request_publication_keeps_the_original_lock_claim(self):
        with patch("lurker_lab.suites.coordinator.HostLock") as lock, \
             patch("lurker_lab.suites.coordinator.prepare_transfer", side_effect=ValueError("controlled input failure")):
            first = observe_host(self.root, self.site, self.host, self.identity, wait=False)
            owner = (self.root / "launch/debian/owner.json").read_bytes()
            second = observe_host(self.root, self.site, self.host, self.identity, wait=False)
        self.assertEqual((first["status"], second["status"]), ("unavailable", "unavailable"))
        self.assertEqual((self.root / "launch/debian/owner.json").read_bytes(), owner)
        self.assertEqual(lock.call_args_list[0].args[2], lock.call_args_list[1].args[2])

    def test_two_coordinators_cannot_dispatch_the_same_round_concurrently(self):
        with collection_lock(self.root / "launch"), \
             patch("lurker_lab.suites.coordinator.inspect_hosts", side_effect=AssertionError("must reject before SSH")):
            with self.assertRaisesRegex(ValueError, "another coordinator"):
                collect_round(self.root, self.site, wait=False)

    def test_invalid_tar_preserves_the_received_bytes_in_quarantine(self):
        self.start()
        roots = self.host.resolved_roots(self.identity.home)
        manifest = "b" * 64
        state = {"status": "terminal", "result": {"status": "INCOMPLETE", "round": self.frozen["plan"]["round"],
                 "host": "debian", "manifest_sha256": manifest,
                 "bundle": str(Path(roots["result_root"]) / self.frozen["plan"]["round"] / "debian/bundle")}}
        raw = b"not a gzip archive"
        import hashlib
        metadata = {"manifest_sha256": manifest, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        def copy(argv, stdout, **kwargs):
            stdout.write(raw)
            return SimpleNamespace(returncode=0, stderr=b"")
        with patch("lurker_lab.suites.coordinator.SSH") as transport, \
             patch("lurker_lab.suites.coordinator.subprocess.run", side_effect=copy):
            transport.return_value.python.return_value = SimpleNamespace(stdout=json_bytes(metadata))
            accepted = collect_host(self.root, self.site, self.host, self.identity, state)
        self.assertEqual((accepted["transfer"], accepted["reason"]), ("invalid", "integrity"))
        quarantined = list((self.root / "quarantine/debian").iterdir())
        self.assertEqual(len(quarantined), 1)
        self.assertEqual((quarantined[0] / "transfer.tar.gz").read_bytes(), raw)
        self.assertEqual(read_json(quarantined[0] / "rejected.json")["reason"], "integrity")

    def test_unreachable_host_publishes_a_predefined_snapshot_without_native_dispatch(self):
        with patch("lurker_lab.suites.coordinator.inspect_hosts", return_value=({}, {"debian": "offline control"})), \
             patch("lurker_lab.suites.coordinator.observe_host", side_effect=AssertionError("must not dispatch unreachable host")):
            result = collect_round(self.root, self.site, wait=False)
        self.assertEqual((result["verdict"], result["counts"]["MISSING"], result["counts"]["planned"]), ("INCOMPLETE", 8, 8))
        self.assertTrue((self.root / "reports/1/index.html").is_file())

    def test_eleven_unreachable_hosts_still_get_all_case_keys_and_individual_reports(self):
        root = self.fixture.fixture.prepare(identifier="pilot-all-collection", host="all", suite="implemented")
        with patch("lurker_lab.suites.coordinator.inspect_hosts", return_value=({}, dict.fromkeys(HOST_IDS, "offline control"))), \
             patch("lurker_lab.suites.coordinator.observe_host", side_effect=AssertionError("unreachable hosts must not dispatch")):
            result = collect_round(root, self.site, wait=False)
        self.assertEqual((result["verdict"], result["counts"]["MISSING"], result["counts"]["planned"]),
                         ("INCOMPLETE", 275, 275))
        self.assertEqual({host["host"] for host in result["hosts"]}, set(HOST_IDS))
        for host in HOST_IDS:
            report = root / "reports/1/hosts" / host
            self.assertTrue((report / "index.html").is_file())
            self.assertTrue((report / "detail.html").is_file())
            self.assertEqual(read_json(report / "results.json")["counts"]["planned"], 25)

    def test_invalid_setup_is_reported_without_acquiring_a_host_lock_or_transferring_sources(self):
        from test_handoff import setup_receipt
        atomic_json(self.site.output_root / "setup/999/hosts/debian/receipt.json", setup_receipt())
        root = self.fixture.fixture.prepare(identifier="pilot-invalid-setup")
        with patch("lurker_lab.suites.coordinator.HostLock", side_effect=AssertionError("invalid setup must not acquire a lock")), \
             patch("lurker_lab.suites.coordinator.transfer_file", side_effect=AssertionError("invalid setup must not transfer")):
            state = observe_host(root, self.site, self.host, self.identity, wait=False)
        self.assertEqual(state, {"status": "blocked", "reason": "apply-receipt-invalid", "lock_retained": False})
        self.assertEqual(read_json(root / "launch/debian/state.json"), state)
