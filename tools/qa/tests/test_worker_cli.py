import io
from pathlib import Path
from unittest.mock import patch
import unittest

from release_fixture import BUILD, release
from lurker_lab.common.source import private_directory
from lurker_lab.common.layout import qa_directory
from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.suites.schema import timestamp
from lurker_lab.suites.worker_cli import MODULE, local_job, main
import test_worker as fixtures


class NativeWorkerEntryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.NativeWorkerControlTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        from lurker_lab.suites.qa_planner import prepare_qa
        from test_planner import tool_identity
        release(self.fixture.fixture.site.roots["package_root"])
        self.plan = prepare_qa(self.fixture.fixture.site, BUILD, version=tool_identity(),
                               pilot="debian", suites=["smoke"]) / "round.json"
        self.host = self.fixture.fixture.site.hosts["debian"]
        self.identity = self.fixture.identity
        self.roots = self.host.resolved_roots(self.identity.home)
        self.round = self.plan.parent.name
        self.result = Path(self.roots["result_root"]) / self.round / "debian"
        self.job = qa_directory(self.roots, self.round)

    def launch(self, job, request_path, request_sha, tools, tools_sha, module):
        private_directory(job.parent)
        job.mkdir(mode=0o700)
        request = read_json(request_path)
        atomic_json(job / "request.json", request)
        atomic_json(job / "claim.json", {"token": request["token"], "request_sha256": request_sha,
                    "tools_sha256": tools_sha, "module": module})
        return {"status": "running"}

    def test_archived_source_round_cannot_dispatch(self):
        with patch("lurker_lab.suites.worker_cli.native_identity", side_effect=AssertionError("no host contact")):
            with self.assertRaisesRegex(ValueError, "historical evidence"):
                local_job(self.fixture.archive / "round.json", "debian", self.result)

    def test_new_launch_and_repeat_observe_use_one_immutable_job(self):
        with patch("lurker_lab.suites.worker_cli.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker_cli.HostLock") as lock, \
             patch("lurker_lab.suites.worker_cli.launch_job", side_effect=self.launch) as launch, \
             patch("lurker_lab.suites.worker_cli.observe_job", return_value={"status": "terminal", "result": {"status": "PASS"}}):
            first = local_job(self.plan, "debian", self.result)
            request = (self.job / "request.json").read_bytes()
            second = local_job(self.plan, "debian", self.result)
        self.assertEqual((first[2]["status"], second[2]["status"]), ("running", "terminal"))
        self.assertEqual((self.job / "request.json").read_bytes(), request)
        self.assertEqual(read_json(self.job / "claim.json")["module"], MODULE)
        self.assertEqual(launch.call_count, 1)
        lock.return_value.acquire.assert_called_once()

    def test_interrupted_preparation_reuses_its_original_lock_owner(self):
        with patch("lurker_lab.suites.worker_cli.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker_cli.HostLock") as lock, \
             patch("lurker_lab.suites.worker_cli.prepare_transfer", side_effect=RuntimeError("controlled transfer failure")):
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, "controlled transfer failure"):
                    local_job(self.plan, "debian", self.result)
        self.assertEqual(lock.call_count, 2)
        self.assertEqual(lock.call_args_list[0].args[2], lock.call_args_list[1].args[2])
        self.assertFalse(self.job.exists())

    def test_unverified_hardware_stops_before_local_mutation(self):
        prefix = "lurker_lab.suites.worker_cli."
        with (patch(prefix + "native_identity", return_value=self.identity),
              patch(prefix + "hardware_problem", return_value="Physical Mac required"),
              patch(prefix + "collection_lock", side_effect=AssertionError("premature preparation")),
              patch(prefix + "HostLock", side_effect=AssertionError("premature host lock"))):
            with self.assertRaisesRegex(ValueError, "Physical Mac"):
                local_job(self.plan, "debian", self.result)

    def test_wrong_result_directory_and_wrong_adapter_cannot_acquire_a_host_lock(self):
        with patch("lurker_lab.suites.worker_cli.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker_cli.HostLock") as lock:
            with self.assertRaisesRegex(ValueError, "result-dir"):
                local_job(self.plan, "debian", self.result.parent)
            with self.assertRaisesRegex(ValueError, "native adapter"):
                local_job(self.plan, "debian", self.result, allowed_hosts={"freebsd"})
            lock.assert_not_called()

    def test_expired_plan_cannot_start_a_new_native_job(self):
        with patch("lurker_lab.suites.worker_cli.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker_cli.utc_now", return_value=timestamp(read_json(self.plan)["deadline"])), \
             patch("lurker_lab.suites.worker_cli.HostLock") as lock, \
             patch("lurker_lab.suites.worker_cli.launch_job") as launch:
            with self.assertRaisesRegex(ValueError, "deadline passed"):
                local_job(self.plan, "debian", self.result)
            lock.assert_not_called()
            launch.assert_not_called()

    def test_uncertain_existing_claim_cannot_be_replaced_by_a_new_launch(self):
        private_directory(self.job)
        atomic_json(self.job / "claim.json", {"module": MODULE})
        with patch("lurker_lab.suites.worker_cli.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker_cli.HostLock") as lock, \
             patch("lurker_lab.suites.worker_cli.launch_job") as launch:
            with self.assertRaises(OSError):
                local_job(self.plan, "debian", self.result)
            lock.assert_not_called()
            launch.assert_not_called()

    def test_changed_saved_request_cannot_be_observed_as_the_original_job(self):
        with patch("lurker_lab.suites.worker_cli.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker_cli.HostLock"), \
             patch("lurker_lab.suites.worker_cli.launch_job", side_effect=self.launch):
            local_job(self.plan, "debian", self.result)
            request = read_json(self.job / "request.json")
            request["token"] = "f" * 32
            atomic_json(self.job / "request.json", request)
            with patch("lurker_lab.suites.worker_cli.observe_job", side_effect=AssertionError("reject before observation")):
                with self.assertRaisesRegex(ValueError, "immutable launch claim"):
                    local_job(self.plan, "debian", self.result)

    def test_terminal_worker_exit_codes_and_nonterminal_ownership_are_fixed(self):
        args = ["--plan", str(self.plan), "--host", "debian", "--result-dir", str(self.result), "--no-wait"]
        for status, code in (("PASS", 0), ("FAIL", 1), ("INCOMPLETE", 2), ("failed", 2)):
            state = {"status": "terminal", "result": {"status": status}}
            with patch("lurker_lab.suites.worker_cli.local_job", return_value=(self.job, self.fixture.frozen["plan"], state)), \
                 patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(main(args), code)
        with patch("lurker_lab.suites.worker_cli.local_job", return_value=(self.job, self.fixture.frozen["plan"], {"status": "stopped"})), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(main(args), 2)
