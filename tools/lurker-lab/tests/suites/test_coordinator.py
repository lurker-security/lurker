from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import subprocess
import sys
from threading import Barrier, Lock, Semaphore
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.transport.jobs import live_identity, observe_job
from lurker_lab.common.source import private_directory
from lurker_lab.suites import worker
from lurker_lab.common.commands import retained_children
from lurker_lab.suites.cli import main
from lurker_lab.suites.coordinator import collect_host, collect_round, host_clock_problem, observe_host, prepare_transfer, run_pilot, start_round
from lurker_lab.suites.collection import collection_lock
from lurker_lab.suites.collection import ingest
from lurker_lab.suites.evidence_transfer import pack_bundle, unpack_bundle
from lurker_lab.suites.inputs_transfer import pack_inputs
from archive_plans import execute_archive
from test_planner import tool_identity
import test_worker as fixtures


class DurableCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("lurker_lab.common.transport.ssh.SSH.run", side_effect=AssertionError("unexpected live SSH")))
        self.fixture = fixtures.NativeWorkerControlTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.archive
        self.site = self.fixture.fixture.site
        self.host = self.site.hosts["debian"]
        self.identity = self.fixture.identity
        self.frozen = self.fixture.frozen
        self.clock = self.enterContext(patch("lurker_lab.suites.coordinator.host_clock_problem", return_value=None))

    def transfer(self, transport, python, path, remote_root):
        return str(Path(remote_root) / (sha256_file(path) + Path(path).suffix))

    def test_invalid_site_exits_before_dispatch_or_preparation(self):
        example = Path(__file__).resolve().parents[3] / 'common/tests/fixtures/site-v1.toml'
        original = example.read_text()
        path = self.fixture.root / 'invalid-site.toml'
        cases = (
            ('[hosts.debian]\nssh = "qa-debian"\n', '', 'hosts must contain exactly'),
            ('qa-debian', 'qa-arch', 'duplicate SSH alias qa-arch'),
            ('cache_root = "~/lurker-lab/cache"', 'cache_root = "~/lurker-lab/work/cache"', 'overlaps'),
            ('build_jobs = 2', 'unknown = true\nbuild_jobs = 2', 'unknown defaults field unknown'),
        )
        argv = ['pilot', '--config', str(path), '--packages', str(self.fixture.root / 'packages'), '--host', 'all']
        with patch('subprocess.Popen', side_effect=AssertionError('invalid inventory started a process')), \
             patch('lurker_lab.suites.cli.run_pilot', side_effect=AssertionError('invalid inventory reached the planner')):
            for before, after, diagnostic in cases:
                with self.subTest(diagnostic=diagnostic), redirect_stderr(StringIO()) as errors:
                    path.write_text(original.replace(before, after))
                    self.assertEqual(main(argv), 64)
                    self.assertIn(diagnostic, errors.getvalue())
                    self.assertFalse((path.parent / 'results').exists())

    def test_file_command_freezes_once_then_waits_for_the_same_round_report(self):
        with patch("lurker_lab.suites.coordinator.prepare_qa", return_value=self.root) as prepare, \
             patch("lurker_lab.suites.coordinator.prepare_transfer") as transfer, \
             patch("lurker_lab.suites.coordinator.collect_round", return_value={"revision": 1}) as collect, \
             redirect_stdout(StringIO()) as output:
            result = run_pilot(self.site, self.fixture.root / "packages", "debian", suites=["file"], cases=[])
        prepare.assert_called_once_with(self.site, self.fixture.root / "packages", pilot="debian",
                                        suites=["file"], cases=[])
        transfer.assert_called_once_with(self.root)
        collect.assert_called_once_with(self.root, self.site, wait=True)
        self.assertEqual(result, {"revision": 1})
        self.assertIn("qualification_round=" + self.root.name, output.getvalue())
        self.assertIn(str(self.root / "reports/1/index.html"), output.getvalue())

    def test_console_reports_the_frozen_round_even_if_input_packing_stops(self):
        with (patch('lurker_lab.suites.coordinator.prepare_transfer', side_effect=OSError('archive creation interrupted')),
              patch('lurker_lab.suites.coordinator.collect_round') as collect, redirect_stdout(StringIO()) as output):
            with self.assertRaisesRegex(OSError, 'archive creation interrupted'):
                start_round(self.root, self.site)
            collect.assert_not_called()
        self.assertEqual(output.getvalue(), f'qualification_round={self.root.name}\n')

    def test_unsynchronized_target_clock_blocks_before_the_host_lock(self):
        self.clock.return_value = "Synchronize both clocks."
        with patch("lurker_lab.suites.coordinator.HostLock") as lock, redirect_stdout(StringIO()) as output:
            result = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
        self.assertEqual(result, {"status": "blocked", "reason": "Synchronize both clocks.", "lock_retained": False})
        self.assertIn("Synchronize both clocks.", output.getvalue())
        self.assertFalse((self.root / "launch/debian/owner.json").exists())
        lock.assert_not_called()

    def test_clock_comparison_allows_request_time_and_rejects_large_skew_in_both_directions(self):
        transport = Mock()
        publish = "lurker_lab.suites.coordinator.utc_now"
        earlier = datetime.fromtimestamp(1796896000, timezone.utc)
        later = datetime.fromtimestamp(1796896015, timezone.utc)
        for target, blocked in ((1796895940, False), (1796896075, False), (1796895939, True), (1796896076, True)):
            with self.subTest(target=target), patch(publish, side_effect=[earlier, later]):
                transport.run.return_value.stdout = f"{target}\n".encode()
                self.assertEqual(host_clock_problem(transport) is not None, blocked)

    def start(self):
        def observation(*args):
            return {"status": "absent"} if args[4] == "observe" else {"status": "running"}
        with patch("lurker_lab.suites.coordinator.HostLock"), \
             patch("lurker_lab.suites.coordinator.resolve", return_value={"python": sys.executable}), \
             patch("lurker_lab.suites.coordinator.transfer_file", side_effect=self.transfer), \
             patch("lurker_lab.suites.coordinator.remote_job", side_effect=observation):
            return observe_host(self.root, self.frozen, self.host, self.identity, wait=False)

    def test_reconnection_reuses_the_original_request_without_a_second_launch(self):
        observations = [{"status": "absent"}, {"status": "running"}, RuntimeError("controlled SSH loss"), {"status": "running"}]
        with patch("lurker_lab.suites.coordinator.HostLock") as lock, \
             patch("lurker_lab.suites.coordinator.resolve", return_value={"python": sys.executable}), \
             patch("lurker_lab.suites.coordinator.transfer_file", side_effect=self.transfer) as transfer, \
             patch("lurker_lab.suites.coordinator.remote_job", side_effect=observations) as job:
            first = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
            request = (self.root / "launch/debian/request.json").read_bytes()
            interrupted = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
            resumed = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
        self.assertEqual((first["status"], interrupted["status"], resumed["status"]), ("running", "unavailable", "running"))
        self.assertTrue(interrupted["lock_retained"])
        self.assertEqual((self.root / "launch/debian/request.json").read_bytes(), request)
        self.assertEqual(sum(call.args[4] == "launch" for call in job.call_args_list), 1)
        self.assertEqual(transfer.call_count, 3)
        lock.return_value.acquire.assert_called_once()

    def test_recovery_uses_current_ssh_and_original_paths_after_site_edits(self):
        self.assertEqual(self.start()["status"], "running")
        request = self.root / "launch/debian/request.json"
        original = request.read_bytes()
        edited = replace(self.host, ssh="new-debian", roots=self.host.roots | {"work_root": "/new/work"})
        fedora = replace(self.site.hosts["fedora"], ssh="new-fedora")
        site = replace(self.site, hosts=self.site.hosts | {"debian": edited, "fedora": fedora}, sha256="d" * 64)
        with (patch("lurker_lab.suites.coordinator.inspect_hosts", return_value=({"debian": self.identity}, {})),
              patch("lurker_lab.suites.coordinator.remote_job", return_value={"status": "running"}) as job,
              patch("lurker_lab.suites.coordinator.publish_snapshot") as publish,
              patch("lurker_lab.suites.coordinator.publish_full_report"),
              patch("lurker_lab.suites.packages.candidates.publish_candidates", return_value=None)):
            collect_round(self.root, site, wait=False)
        job.assert_called_once()
        transport, _, _, _, action, _ = job.call_args.args
        self.assertEqual(action, "observe")
        self.assertEqual(transport.host.ssh, edited.ssh)
        self.assertEqual(transport.host.roots, self.host.roots)
        self.assertEqual(request.read_bytes(), original)
        publish.assert_called_once()

    def test_unclaimed_host_cannot_be_redirected_by_an_alias_change(self):
        host = replace(self.host, ssh="other-machine")
        with patch("lurker_lab.suites.coordinator.HostLock") as lock:
            state = observe_host(self.root, self.frozen, host, self.identity, wait=False)
        self.assertEqual(state["status"], "blocked")
        self.assertFalse(state["lock_retained"])
        self.assertIn("no recorded machine identity", state["reason"])
        lock.assert_not_called()

    def test_new_boot_can_collect_terminal_evidence_and_cannot_launch_a_worker(self):
        self.assertEqual(self.start()["status"], "running")
        request_path = self.root / "launch/debian/request.json"
        original = request_path.read_bytes()
        new_boot = replace(self.identity, boot="new boot of the same host")
        terminal = {"status": "terminal", "result": {"worker": "original"}}
        with patch("lurker_lab.suites.coordinator.remote_job", side_effect=[terminal, {"status": "absent"}]) as job, \
             patch("lurker_lab.suites.coordinator.HostLock") as lock:
            self.assertEqual(observe_host(self.root, self.frozen, self.host, new_boot, wait=True), terminal)
            self.assertEqual(observe_host(self.root, self.frozen, self.host, new_boot, wait=True),
                             {"status": "stopped", "reason": "new boot with no original terminal receipt",
                              "lock_retained": True})
            foreign = replace(new_boot, machine="different machine")
            self.assertEqual(observe_host(self.root, self.frozen, self.host, foreign, wait=True)["status"], "unavailable")
        self.assertEqual(request_path.read_bytes(), original)
        self.assertEqual([call.args[4] for call in job.call_args_list], ["observe", "observe"])
        lock.assert_not_called()

    def test_wait_retries_timed_out_observations_without_another_launch(self):
        from lurker_lab.common.transport.ssh import RemoteTimeout

        observed = [{"status": "absent"}, {"status": "running"}, RemoteTimeout("banner exchange timed out"),
                    {"status": "process-check-pending"}, {"status": "terminal", "result": {"worker": "original"}}]
        prefix = "lurker_lab.suites.coordinator."
        with (patch(prefix + "HostLock") as lock,
              patch(prefix + "resolve", return_value={"python": sys.executable}),
              patch(prefix + "transfer_file", side_effect=self.transfer) as transfer,
              patch(prefix + "remote_job", side_effect=observed) as job,
              patch(prefix + "time.sleep") as sleep, redirect_stdout(StringIO()) as output):
            result = observe_host(self.root, self.frozen, self.host, self.identity, wait=True)
        self.assertEqual(result, {"status": "terminal", "result": {"worker": "original"}})
        self.assertEqual([call.args[4] for call in job.call_args_list], ["observe", "launch", "observe", "observe", "observe"])
        self.assertEqual([item.args[0] for item in sleep.call_args_list], [60, 30, 60])
        self.assertIn("waiting for SSH observation", output.getvalue())
        self.assertIn("waiting for process observation", output.getvalue())
        self.assertEqual(transfer.call_count, 3)
        lock.return_value.acquire.assert_called_once()

    def test_qa_transfer_retry_rechecks_boot_and_never_replays_launch(self):
        from lurker_lab.common.transport.ssh import RemoteError
        from lurker_lab.suites.coordinator import prepare_call
        plan = {"schema": 3, "deadline": "2099-01-01T00:00:00Z"}
        prefix = "lurker_lab.suites.coordinator."
        action = Mock(side_effect=[RemoteError("disconnect"), "verified", RemoteError("disconnect")])
        with (patch(prefix + "parse_identity", side_effect=[self.identity, replace(self.identity, boot="new")]),
              patch(prefix + "time.sleep") as sleep):
            self.assertEqual(prepare_call(Mock(), self.identity, plan, True, action), "verified")
            with self.assertRaisesRegex(ValueError, "identity changed"):
                prepare_call(Mock(), self.identity, plan, True, action)
        self.assertEqual(action.call_count, 3)
        self.assertEqual([item.args[0] for item in sleep.call_args_list], [30, 30])

    def test_running_observation_reports_only_a_case_from_this_host_and_round(self):
        from lurker_lab.suites.progress import record_progress
        plan = self.frozen["plan"]
        rows = [row for row in plan["plan"] if row["host"] == self.host.id]
        progress = dict(schema=1, host=self.host.id, round=plan["round"], updated=plan["created"],
                        current_key=rows[0]["key"], completed=0, planned=len(rows))
        job = private_directory(self.root / "job")
        atomic_json(job / "worker.json", {"pid": 10})
        atomic_json(job / "progress.json", progress)
        with patch("lurker_lab.common.transport.jobs.live_identity", return_value=True):
            state = observe_job(job)
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(record_progress(state, plan, self.host.id, self.root), progress)
            for field in ({"host": "ubuntu"}, {"round": "other"}, {"current_key": "foreign"}, {"completed": -1}):
                self.assertIsNone(record_progress(dict(state, progress=progress | field), plan, self.host.id, self.root))
        self.assertIn(rows[0]["key"], output.getvalue())
        self.assertEqual(read_json(self.root / "progress.json"), progress)

    def test_lost_launch_reply_reconnects_to_original_job(self):
        from lurker_lab.common.transport.ssh import RemoteError

        terminal = {"status": "terminal", "result": {"worker": "original"}}
        prefix = "lurker_lab.suites.coordinator."
        with (patch(prefix + "HostLock"),
              patch(prefix + "resolve", return_value={"python": sys.executable}),
              patch(prefix + "transfer_file", side_effect=self.transfer),
              patch(prefix + "remote_job", side_effect=[{"status": "absent"}, RemoteError("lost"), terminal]) as job,
              patch(prefix + "time.sleep") as sleep, redirect_stdout(StringIO())):
            result = observe_host(self.root, self.frozen, self.host, self.identity, wait=True)
        self.assertEqual(result, terminal)
        self.assertEqual([item.args[4] for item in job.call_args_list], ["observe", "launch", "observe"])
        self.assertLessEqual(job.call_args.kwargs["timeout"], 30)
        sleep.assert_called_once_with(30)
        record = read_json(self.root / "launch/debian/observation.json")
        self.assertTrue(record["connected"])
        self.assertEqual(record["attempts"], 2)

    def test_old_permissions_and_withdrawn_devices_only_allow_observation(self):
        from json import loads
        self.start()
        prefix = "lurker_lab.suites.coordinator."
        for legacy in (True, False):
            inventory = loads(self.frozen["files"]["inventory.json"])
            record = inventory["hosts"]["debian"]
            if legacy:
                for flag in ("allow_reboot", "allow_hardware_stress_tests", "allow_physical_device_tests"):
                    del record[flag]
                record.update(reboot_guest=True, allow_disruptive_tests=True)
            else:
                record["devices"] = [{"kind": "guest-disk", "serial": "withdrawn"}]
            files = self.frozen["files"] | {"inventory.json": json_bytes(inventory)}
            frozen = self.frozen | {"files": files}
            with (patch(prefix + "verify_archive", return_value=frozen),
                  patch(prefix + "inspect_hosts", return_value=({"debian": self.identity}, {})),
                  patch(prefix + "remote_job", return_value={"status": "absent"}) as job,
                  patch(prefix + "publish_snapshot"), patch(prefix + "publish_full_report"),
                  patch("lurker_lab.suites.packages.candidates.publish_candidates", return_value=None)):
                collect_round(self.root, self.site, wait=False)
            self.assertEqual([call.args[4] for call in job.call_args_list], ["observe"])

    def test_revoked_physical_permission_stops_a_pending_launch(self):
        self.start()
        host = replace(self.host, devices=({"kind": "physical-sample"},), allow_physical_device_tests=False)
        frozen = self.frozen | {"plan": self.frozen["plan"] | {"schema": 3}}
        with patch("lurker_lab.suites.coordinator.remote_job", return_value={"status": "absent"}) as job:
            refused = observe_host(self.root, frozen, host, self.identity, wait=False)
        self.assertIn("allow_physical_device_tests", refused["reason"])
        self.assertEqual([call.args[4] for call in job.call_args_list], ["observe-claim"])

    def test_revoked_permission_prevents_a_pending_launch_but_allows_collection(self):
        self.start()
        row = {"host": "debian", "recipe_sha256": "fault"}
        frozen = self.frozen | {"plan": self.frozen["plan"] | {"schema": 3, "plan": [row]},
                                "catalog": {"recipes": {"fault": {"operation": "power-loss"}}}}
        terminal = {"status": "terminal"}
        with patch("lurker_lab.suites.coordinator.remote_job", side_effect=[{"status": "absent"}, terminal]) as job:
            refused = observe_host(self.root, frozen, self.host, self.identity, wait=False)
            self.assertIn("allow_hardware_stress_tests", refused["reason"])
            self.assertEqual(observe_host(self.root, frozen, self.host, self.identity, wait=False), terminal)
        self.assertEqual([call.args[4] for call in job.call_args_list], ["observe-claim", "observe-claim"])

    def test_package_worker_missing_after_lost_reply_is_never_launched_twice(self):
        from lurker_lab.common.transport.ssh import RemoteError
        prefix = "lurker_lab.suites.coordinator."
        self.start()
        frozen = self.frozen | {"plan": self.frozen["plan"] | {"schema": 3, "deadline": "2099-01-01T00:00:00Z"}}
        absent = {"status": "absent"}
        with (patch(prefix + "remote_job", side_effect=[absent, RemoteError("lost"), absent]) as job,
              patch(prefix + "transfer_file", side_effect=AssertionError("no duplicate inputs"))):
            first = observe_host(self.root, frozen, self.host, self.identity, wait=False)
            resumed = observe_host(self.root, frozen, self.host, self.identity, wait=False)
        self.assertEqual(first["status"], "ssh-observation-pending")
        self.assertIn("uncertain original launch", resumed["reason"])
        self.assertEqual([call.args[4] for call in job.call_args_list], ["observe-claim", "launch", "observe-claim"])
        self.assertEqual(job.call_args.args[6], sha256_file(self.root / "launch/debian/request.json"))

    def test_prepared_transfer_cannot_silently_change_between_dispatch_attempts(self):
        record = prepare_transfer(self.root)
        self.assertEqual(prepare_transfer(self.root), record)
        path = self.root / "launch/inputs.tar.gz"
        path.write_bytes(path.read_bytes() + b"changed transfer")
        with self.assertRaisesRegex(ValueError, "changed after preparation"):
            prepare_transfer(self.root)

    def test_parallel_collection_prepares_one_input_archive(self):
        concurrent = 4
        start = Barrier(concurrent)

        def request(_index):
            start.wait(timeout=10)
            return prepare_transfer(self.root)

        with patch('lurker_lab.suites.coordinator.pack_inputs', wraps=pack_inputs) as pack:
            with ThreadPoolExecutor(max_workers=concurrent) as executor:
                records = list(executor.map(request, range(concurrent)))
            pack.assert_called_once()
        self.assertEqual(records, [records[0]] * concurrent)
        self.assertEqual(sha256_file(self.root / 'launch/inputs.tar.gz'), records[0]['sha256'])

    def test_interrupted_unpublished_transfer_rebuilds_without_changing_the_host_claim(self):
        original = prepare_transfer(self.root)
        launch = self.root / 'launch'
        archive, stamp = launch / 'inputs.tar.gz', launch / 'inputs.json'
        request = launch / 'debian/request.json'
        atomic_json(request, {'archive_sha256': original['sha256']})
        request_bytes = request.read_bytes()
        stamp.unlink()
        archive.write_bytes(b'interrupted archive')
        self.assertEqual(prepare_transfer(self.root), original)
        self.assertEqual(request.read_bytes(), request_bytes)
        self.assertEqual(sha256_file(archive), original['sha256'])
        [retained] = launch.glob('interrupted-inputs-*.tar.gz')
        self.assertEqual(retained.read_bytes(), b'interrupted archive')

    def test_unpublished_transfer_refuses_a_different_original_host_digest(self):
        launch = self.root / 'launch'
        atomic_json(launch / 'debian/request.json', {'archive_sha256': 'a' * 64})
        with self.assertRaisesRegex(ValueError, 'differs from a frozen host request'):
            prepare_transfer(self.root)
        self.assertFalse((launch / 'inputs.json').exists())
        self.assertFalse((launch / 'inputs.tar.gz').exists())

    def test_lost_launch_reply_observes_the_accepted_worker_without_retransferring(self):
        accepted = None

        def native_job(_transport, _python, _tools, _digest, action, job_root, *arguments):
            nonlocal accepted
            if action == "launch":
                self.assertIsNone(accepted)
                accepted = (job_root, arguments[1])
                raise RuntimeError("SSH reply lost after native launch")
            if accepted is None:
                return {"status": "absent"}
            self.assertEqual(job_root, accepted[0])
            return {"status": "terminal", "result": {"worker": "original"}}

        prefix = "lurker_lab.suites.coordinator."
        with patch(prefix + "HostLock") as lock, \
             patch(prefix + "resolve", return_value={"python": sys.executable}), \
             patch(prefix + "transfer_file", side_effect=self.transfer) as transfer, \
             patch(prefix + "remote_job", side_effect=native_job) as job:
            interrupted = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
            request = self.root / "launch/debian/request.json"
            checksum = sha256_file(request)
            resumed = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
        self.assertTrue(interrupted["lock_retained"])
        self.assertEqual(interrupted["status"], "unavailable")
        self.assertEqual(resumed, {"status": "terminal", "result": {"worker": "original"}})
        self.assertEqual([call.args[4] for call in job.call_args_list], ["observe", "launch", "observe"])
        self.assertEqual(accepted[1], checksum)
        self.assertEqual(sha256_file(request), checksum)
        self.assertEqual(transfer.call_count, 3)
        lock.return_value.acquire.assert_called_once()

    def test_failure_before_request_publication_keeps_the_original_lock_claim(self):
        with (patch("lurker_lab.suites.coordinator.HostLock") as lock,
              patch("lurker_lab.suites.coordinator.resolve", return_value={"python": sys.executable}),
              patch("lurker_lab.suites.coordinator.prepare_transfer", side_effect=ValueError("controlled input failure"))):
            first = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
            owner = (self.root / "launch/debian/owner.json").read_bytes()
            second = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
        self.assertEqual((first["status"], second["status"]), ("unavailable", "unavailable"))
        self.assertEqual((self.root / "launch/debian/owner.json").read_bytes(), owner)
        self.assertEqual(lock.call_args_list[0].args[2], lock.call_args_list[1].args[2])

    def test_live_timeout_retains_the_original_lock_and_collection_does_not_relaunch(self):
        release = self.fixture.root / 'release-fixture'
        script = ('import pathlib, sys, time\n'
                  'end = time.monotonic() + 30\n'
                  'while not pathlib.Path(sys.argv[1]).exists() and time.monotonic() < end:\n'
                  '    time.sleep(0.05)\n')
        operations, launches = [], []

        def release_fixture():
            release.touch()
            if operations:
                identity = operations[0]['process']
                deadline = time.monotonic() + 5
                while identity in retained_children() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertNotIn(identity, retained_children())

        self.addCleanup(release_fixture)

        def fixture_case(case, context):
            inputs = context['inputs']
            command = [sys.executable, '-I', '-S', '-c', script, str(release)]
            result = case.operation('guarded-fixture', command, inputs.source, inputs.environment, timeout_seconds=1)
            operations.append(result)
            case.check('source-clean', result['exit'] == 0, log=result['published_log'], failure_reason='timeout')

        def remote_job(_transport, _python, _tools, _digest, action, job_root, *arguments):
            job = Path(job_root)
            if action == 'launch':
                self.assertFalse(job.exists())
                launches.append(arguments[1])
                request = read_json(self.root / 'launch/debian/request.json')
                local = self.fixture.request | {'token': request['token']}
                atomic_json(private_directory(job) / 'terminal.json', execute_archive(local, job))
            return observe_job(job)

        path = self.fixture.root / 'timeout-transfer.tar.gz'

        def pack(_python, _code, args, **_kwargs):
            _tools, _digest, bundle, _archive, round_id, host, plan, manifest = args
            if not path.exists():
                pack_bundle(bundle, path, round_id, host, plan, manifest)
            return SimpleNamespace(stdout=json_bytes({'bytes': path.stat().st_size, 'sha256': sha256_file(path),
                                                      'manifest_sha256': manifest}))

        def copy(_argv, *, stdout, **_kwargs):
            stdout.write(path.read_bytes())
            return SimpleNamespace(returncode=0)

        coordinator = 'lurker_lab.suites.coordinator.'
        with patch(coordinator + 'inspect_hosts', return_value=({'debian': self.identity}, {})), \
             patch(coordinator + 'SSH', return_value=SimpleNamespace(python=pack, host=self.host)), \
             patch(coordinator + 'subprocess', SimpleNamespace(run=copy, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL,
                                                        TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)), \
             patch(coordinator + 'resolve', return_value={'python': sys.executable}), \
             patch(coordinator + 'transfer_file', side_effect=self.transfer), patch(coordinator + 'remote_job', remote_job), \
             patch(coordinator + 'HostLock') as dispatch_lock, patch.object(worker, 'HostLock') as worker_lock, \
             patch.object(worker, 'native_identity', return_value=self.identity), \
             patch.object(worker, 'tools_identity', side_effect=tool_identity), \
             patch.object(worker, 'observe_inputs', side_effect=lambda *_args: self.fixture.ready_observation()), \
             patch.object(worker, 'checkout_capacity', return_value={'ready': True}), \
             patch.object(worker, 'case_capacity', return_value={'ready': True, 'admission_enforced': True}), \
             patch.object(worker, 'execute_case', side_effect=fixture_case):
            first = collect_round(self.root, self.site, wait=False)
            [action] = operations
            self.assertEqual((action['status'], action['exit'], action['retained']), ('timeout', None, True))
            identity = action['process']
            self.assertTrue(live_identity(identity))
            self.assertIn(identity, retained_children())
            terminal = read_json(self.root / 'launch/debian/state.json')['result']
            self.assertTrue(terminal['lock_retained'])
            replayed = collect_round(self.root, self.site, wait=False)
            self.assertEqual(replayed['cases'], first['cases'])
            self.assertEqual(replayed['counts'], first['counts'])
            self.assertEqual(replayed['revision'], 2)
            self.assertTrue(live_identity(identity))
            request = self.root / 'launch/debian/request.json'
            self.assertEqual(launches, [sha256_file(request)])
            dispatch_lock.assert_called_once()
            worker_lock.assert_called_once()
            self.assertEqual(dispatch_lock.call_args.args[2], worker_lock.call_args.args[2])
            worker_lock.return_value.release.assert_not_called()
        [timeout] = [case for case in first['cases'] if case['status'] == 'FAIL']
        self.assertEqual(first['verdict'], 'FAIL')
        self.assertEqual((timeout['reason'], timeout['first_step']), ('timeout', 'source-clean'))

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
            accepted = collect_host(self.root, self.frozen, self.host, self.identity, state)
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
                         ("INCOMPLETE", 361, 361))
        self.assertEqual({host["host"] for host in result["hosts"]}, set(HOST_IDS))
        for host in HOST_IDS:
            report = root / "reports/1/hosts" / host
            self.assertTrue((report / "index.html").is_file())
            self.assertTrue((report / "detail.html").is_file())
            from lurker_lab.suites.planning.catalog import LINUX
            self.assertEqual(read_json(report / "results.json")["counts"]["planned"],
                             {'netbsd': 31}.get(host, 35 if host in LINUX else 30))

    def test_source_archive_collection_cannot_launch_or_relaunch(self):
        with patch("lurker_lab.suites.coordinator.HostLock", side_effect=AssertionError("no lock")):
            state = observe_host(self.root, self.frozen, self.host, self.identity, wait=False, observe_only=True)
            self.assertEqual(state["status"], "unavailable")
        self.start()
        with patch("lurker_lab.suites.coordinator.remote_job", return_value={"status": "absent"}) as job:
            state = observe_host(self.root, self.frozen, self.host, self.identity, wait=False, observe_only=True)
        self.assertEqual(state["status"], "absent")
        self.assertEqual([call.args[4] for call in job.call_args_list], ["observe"])

    def test_missing_python_blocks_before_lock_or_transfer(self):
        prefix = "lurker_lab.suites.coordinator."
        with (patch(prefix + "resolve", return_value={"python": None}),
              patch(prefix + "HostLock", side_effect=AssertionError("must not acquire a lock")),
              patch(prefix + "transfer_file", side_effect=AssertionError("must not transfer"))):
            state = observe_host(self.root, self.frozen, self.host, self.identity, wait=False)
        self.assertEqual(state["status"], "blocked")
        self.assertIn("Python 3.11", state["reason"])
        self.assertFalse(state["lock_retained"])
        self.assertEqual(read_json(self.root / "launch/debian/state.json"), state)

    def test_parallel_transfers_serialize_valid_bundle_publication(self):
        self.start()
        native = self.fixture.check_blocked_preflight(self.fixture.request, 8)
        archive = self.fixture.root / "native-transfer.tar.gz"
        metadata = pack_bundle(native["bundle"], archive, self.frozen["plan"]["round"], "debian",
                               self.frozen["plan_sha256"], native["manifest_sha256"])
        raw = archive.read_bytes()
        state = {"status": "terminal", "result": native}
        ready, exclusive = Barrier(2), Semaphore(1)

        def unpack(*args):
            result = unpack_bundle(*args)
            ready.wait(timeout=10)
            return result

        def publish(*args):
            self.assertTrue(exclusive.acquire(blocking=False), "parallel transfer entered the publication section")
            try:
                time.sleep(0.05)
                return ingest(*args)
            finally:
                exclusive.release()

        def copy(argv, stdout, **kwargs):
            stdout.write(raw)
            return SimpleNamespace(returncode=0, stderr=b"")

        guard = Lock()
        with patch("lurker_lab.suites.coordinator.SSH") as transport, \
             patch("lurker_lab.suites.coordinator.subprocess.run", side_effect=copy), \
             patch("lurker_lab.suites.coordinator.unpack_bundle", side_effect=unpack), \
             patch("lurker_lab.suites.coordinator.ingest", side_effect=publish), ThreadPoolExecutor(2) as pool:
            transport.return_value.python.return_value = SimpleNamespace(stdout=json_bytes(metadata))
            jobs = [pool.submit(collect_host, self.root, self.frozen, self.host, self.identity, state,
                                publication_lock=guard) for _ in range(2)]
            results = [job.result(timeout=20) for job in jobs]
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0]["transfer"], "verified")
        self.assertFalse((self.root / "quarantine").exists())

    def test_all_host_threads_share_one_publication_guard(self):
        root = self.fixture.fixture.prepare(identifier="pilot-publication-guard", host="all", suite="implemented")
        guards = []

        def collected(root, frozen, host, identity, state, *, publication_lock):
            guards.append(publication_lock)
            return {"host": host.id, "manifest_sha256": None, "transfer": "missing", "reason": "no-host"}

        with patch("lurker_lab.suites.coordinator.inspect_hosts", return_value=(dict.fromkeys(HOST_IDS, self.identity), {})), \
             patch("lurker_lab.suites.coordinator.observe_host", return_value={"status": "running"}), \
             patch("lurker_lab.suites.coordinator.collect_host", side_effect=collected):
            collect_round(root, self.site, wait=False)
        self.assertEqual(len(guards), 11)
        self.assertEqual(len({id(guard) for guard in guards}), 1)
