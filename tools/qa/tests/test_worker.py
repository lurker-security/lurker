from copy import deepcopy
from dataclasses import replace
import hashlib
import io
import os
from pathlib import Path
import shutil
import sys
from unittest.mock import patch
import unittest

from release_fixture import BUILD, release
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.frozen import freeze_archive, verify_archive
from lurker_lab.suites.inputs_transfer import pack_inputs
from lurker_lab.suites.worker import execute, main, required_tools
from lurker_lab.common.build_temporary import prepare_temporary
from lurker_lab.suites.planning.catalog import pilot_catalog
from lurker_lab.suites.packages.candidates import candidate_bytes, load_candidates, publish_candidates
from lurker_lab.build.deb_build import ASSETS as LINUX_ASSETS
from lurker_lab.suites.operations import supported_operations
from archive_plans import execute_archive, prepare_pilot, prepare_qualification
import test_planner as fixtures


TEST_TOOLS = "python git cargo rustc go java cc c++ cmake maven jextract make patch gpg openssl age age-keygen readelf pkg-config uv".split()


class NativeWorkerControlTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("lurker_lab.suites.fixtures.bundled_pdf", side_effect=OSError("missing bundled fixture")))
        self.fixture = fixtures.FrozenPilotPlannerTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.fixture.root
        self.identity = Identity("debian", "Linux", "x86_64", "6.12", "debian", "13", os.getuid(),
                                 str(self.root / "home"), "e" * 64, "native-control-boot", "/usr/bin/sudo")
        self.archive = self.fixture.prepare()
        self.frozen = verify_archive(self.archive)
        self.job = self.root / "worker-job"
        self.job.mkdir(mode=0o700)
        self.request = self.packet(self.archive)
        def tracked_temporary(temp_root):
            value = prepare_temporary(temp_root)
            self.addCleanup(shutil.rmtree, value["path"], ignore_errors=True)
            return value
        temporary = patch("lurker_lab.suites.worker.prepare_temporary", side_effect=tracked_temporary)
        temporary.start()
        self.addCleanup(temporary.stop)

    def packet(self, archive):
        frozen = verify_archive(archive)
        transfer = archive.parent / (archive.name + "-inputs.tar.gz")
        packed = pack_inputs(archive, transfer)
        return {"schema": 1, "round": frozen["plan"]["round"], "host": read_json(archive / "inventory.json")["hosts"][self.identity.host_id],
                "identity": self.identity.record(), "token": "1" * 32, "plan_sha256": frozen["plan_sha256"],
                "archive": str(transfer), "archive_sha256": packed["sha256"], "tools_path": str(archive / "tools.zip"),
                "tools_sha256": sha256_file(archive / "tools.zip"), "python": sys.executable}

    def test_stopped_package_round_skips_new_cases_but_restores_the_installation(self):
        self.check_stopped_package_round()

    def test_gentoo_package_commands_use_only_the_shared_environment(self):
        self.identity = replace(self.identity, host_id="gentoo", distribution="gentoo")
        self.check_stopped_package_round()

    def check_stopped_package_round(self):
        from lurker_lab.common.commands import TEST_ENVIRONMENT
        from lurker_lab.common.layout import prepare_layout
        from lurker_lab.suites.abort import stop_worker, stop_requested
        from lurker_lab.suites.qa_planner import prepare_qa
        from lurker_lab.suites.reports.verify_package import verify_package

        host = self.identity.host_id
        package = release(self.fixture.site.roots["package_root"], [host])
        roots = self.fixture.site.hosts[host].resolved_roots(self.identity.home)
        prepare_layout(roots, "package_root")
        shutil.copytree(package, Path(roots["package_root"]) / BUILD)
        archive = prepare_qa(self.fixture.site, BUILD, version=fixtures.tool_identity(),
                             pilot=host, suites=("cli",), cases=("A01",))
        self.job = self.job / archive.name
        self.job.mkdir(mode=0o700)
        request = self.packet(archive)
        atomic_json(self.job / "request.json", request)
        digest = sha256_file(self.job / "request.json")
        atomic_json(self.job / "claim.json", dict(token=request["token"], module="lurker_lab.suites.worker",
                    request_sha256=digest, tools_sha256=request["tools_sha256"]))
        args = digest, request["tools_sha256"], request["plan_sha256"]
        with self.assertRaisesRegex(ValueError, "claim"):
            stop_worker(self.job, *args, "ubuntu")
        self.assertFalse(stop_requested(self.job, request))
        calls = []

        def action(case, context):
            self.assertLessEqual(set(context["inputs"].environment), TEST_ENVIRONMENT)
            calls.append(case.planned["id"])
            if case.planned["id"] == "B05":
                context["state"]["candidate"] = context["assignment"]
                artifacts = context["state"]["artifacts"]
                artifacts.append(artifacts[0] | {"name": "control", "kind": "installed"})
                self.assertTrue(stop_worker(self.job, *args, host))
                self.assertTrue(stop_worker(self.job, *args, host))
                self.assertFalse(stop_requested(self.job, request | {"token": "2" * 32}))
            case.artifact_sha256 = context["assignment"]["sha256"]
            for check in case.recipe["assertions"]:
                case.check(check["id"], check["expected"])

        with (patch("lurker_lab.suites.worker.native_identity", return_value=self.identity),
              patch("lurker_lab.suites.worker.HostLock") as lock,
              patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()),
              patch("lurker_lab.suites.worker.observe_inputs", return_value=self.ready_observation()),
              patch("lurker_lab.suites.worker.case_capacity", return_value={"ready": True}),
              patch("lurker_lab.suites.worker.install_assignment", side_effect=action),
              patch("lurker_lab.suites.worker.restore_assignment", side_effect=action),
              patch("lurker_lab.suites.worker.execute_case", side_effect=AssertionError("case started"))):
            result = execute(request, self.job)
            lock.return_value.release.assert_called_once()
        self.assertEqual(calls, ["B05", "B06"])
        verify_package(Path(result["bundle"]) / "report")
        report = read_json(Path(result["bundle"]) / "report/results.json")
        self.assertTrue(report["interrupted"])
        self.assertEqual(report["verdict"], "INCOMPLETE")
        self.assertGreater(report["counts"]["NOT RUN"], 0)
        self.assertEqual(report["counts"]["NOT RUN"], report["counts"]["planned"])
        self.assertTrue(all(r["status"] == "PASS" for r in report["operations"]))
        self.assertIn("Partial report", Path(result["report"]).read_text())

    def test_package_round_without_file_publishes_every_block_without_source(self):
        from lurker_lab.suites.qa_planner import prepare_qa

        release(self.fixture.site.roots["package_root"])
        archive = prepare_qa(self.fixture.site, BUILD, version=fixtures.tool_identity())
        request = self.packet(archive)
        count = sum(row["host"] == "debian" for row in read_json(archive / "round.json")["plan"])
        with (patch("archive_plans.load_profile", side_effect=AssertionError("no setup profile")),
              patch("lurker_lab.suites.worker.retire_build_target", side_effect=AssertionError("no build")),
              patch("lurker_lab.suites.worker.case_capacity", side_effect=AssertionError("no case execution"))):
            result = self.check_blocked_preflight(request, count, host_ready=True, package_round=True)
        probes = list((Path(result["bundle"]) / "evidence").glob("*-blocked-probe.json"))
        self.assertEqual(len(probes), count)
        self.assertTrue(all(read_json(path)["capability"] == "assigned-package" for path in probes))
        record = read_json(Path(result["bundle"]) / "host.json")
        self.assertIsNone(record["profile_sha256"])
        self.assertEqual(record["packages"], [])

    def test_campaign_workers_rederive_catalog_and_refuse_absent_packages(self):
        from lurker_lab.suites.qa_planner import prepare_qa

        release(self.fixture.site.roots["package_root"])
        linux = self.identity
        self.fixture.site.hosts["debian"] = replace(self.fixture.site.hosts["debian"],
                                                    allow_reboot=False, allow_hardware_stress_tests=True)
        for identity, campaign, expected in ((linux, "firefox", 3),
                                             (linux, "io-error", 5),
                                             (linux, "power-loss", 3), (linux, "full-storage", 8)):
            with self.subTest(campaign=campaign):
                self.identity = identity
                self.job = self.root / campaign
                self.job.mkdir(mode=0o700)
                archive = prepare_qa(self.fixture.site, BUILD, version=fixtures.tool_identity(),
                                     pilot=identity.host_id, campaign=campaign)
                result = self.check_blocked_preflight(self.packet(archive), expected, host_ready=True, package_round=True)
                probes = list((Path(result["bundle"]) / "evidence").glob("*-blocked-probe.json"))
                self.assertEqual(len(probes), expected)
                self.assertTrue(all(read_json(path)["capability"] == "assigned-package" for path in probes))

    def test_blocked_preflight_produces_all_predefined_receipts_and_an_offline_incomplete_report(self):
        self.check_blocked_preflight(self.request, 8)

    def test_file_selection_produces_every_receipt_and_both_reports_without_a_model(self):
        archive = self.fixture.prepare(identifier="pilot-file-control", suite="file")
        self.check_blocked_preflight(self.packet(archive), 23)

    def test_frontend_selection_produces_helper_and_credential_receipts_without_a_model(self):
        archive = self.fixture.prepare(identifier="pilot-frontend-control", suite="frontend")
        self.check_blocked_preflight(self.packet(archive), 13)

    def test_combined_selection_keeps_all_thirty_five_linux_receipts_and_reports(self):
        archive = self.fixture.prepare(identifier="pilot-implemented-control", suite="implemented")
        self.check_blocked_preflight(self.packet(archive), 35)

    def test_worker_executes_only_its_thirty_five_linux_keys_from_an_eleven_host_plan(self):
        archive = self.fixture.prepare(identifier="pilot-all-hosts-control", host="all", suite="implemented")
        self.check_blocked_preflight(self.packet(archive), 35)

    def test_worker_revalidates_an_admitted_full_round_before_native_phases(self):
        registered = {host: supported_operations(host) for host in HOST_IDS}

        def control_catalog(lockfile_sha256, *, mac_usb_assigned, reboot_hosts):
            self.assertFalse(mac_usb_assigned)
            self.assertEqual(reboot_hosts, set())
            catalog, rows = pilot_catalog(HOST_IDS, lockfile_sha256, registered)
            return catalog | {"kind": "qualification"}, rows

        with (patch("archive_plans.qualification_catalog", side_effect=control_catalog),
              patch("lurker_lab.suites.fixtures.bundled_pdf", side_effect=OSError("missing bundled fixture"))):
            archive = prepare_qualification(self.fixture.site, self.fixture.source, "HEAD", version=fixtures.tool_identity())
        request = self.packet(archive)
        with patch("lurker_lab.suites.worker.qualification_catalog", side_effect=control_catalog) as admission:
            self.check_blocked_preflight(request, 8)
            admission.assert_called_once_with(sha256_file(self.fixture.source / "lurker/Cargo.lock"), mac_usb_assigned=False,
                                              reboot_hosts=set())

    def test_storage_selection_reports_every_linux_case_when_preflight_blocks(self):
        archive = self.fixture.prepare(identifier="pilot-storage-control", suite="storage")
        self.check_blocked_preflight(self.packet(archive), 10)

    def test_policy_selection_reports_all_five_refusals_when_preflight_blocks(self):
        archive = self.fixture.prepare(identifier="pilot-policy-control", suite="policy")
        self.check_blocked_preflight(self.packet(archive), 13)

    def test_insufficient_checkout_space_reports_every_case_without_cloning(self):
        self.check_blocked_preflight(self.request, 8, capacity_ready=False, host_ready=True)

    def test_unavailable_short_temporary_storage_blocks_before_source_checkout(self):
        with patch("lurker_lab.suites.worker.prepare_temporary", side_effect=OSError("unavailable native temporary storage")):
            self.check_blocked_preflight(self.request, 8, host_ready=True)

    def test_native_evidence_is_private_with_a_group_writable_login_umask(self):
        previous = os.umask(0o002)
        self.addCleanup(os.umask, previous)
        self.check_blocked_preflight(self.request, 8)
        roots = self.fixture.site.hosts["debian"].resolved_roots(self.identity.home)
        evidence = Path(roots["result_root"]) / self.request["round"] / "debian/facts/evidence"
        self.assertTrue((evidence / "checkout-capacity.json").is_file())
        self.assertEqual(evidence.stat().st_mode & 0o777, 0o700)

    def test_failed_build_retirement_publishes_the_report_and_retains_the_lock(self):
        with patch("lurker_lab.suites.worker.retire_build_target", return_value={
                "schema": 1, "clean": False, "status": "retained", "reason": "cleanup-unavailable"}):
            result = self.check_blocked_preflight(self.request, 8, expected_retained=True)
        self.assertEqual(read_json(Path(result["bundle"]) / "host.json")["retained"], ["build-target"])

    def test_rejected_environment_blocks_installation_without_recording_its_value(self):
        from lurker_lab.common.layout import prepare_layout
        from lurker_lab.suites.qa_planner import prepare_qa

        package = release(self.fixture.site.roots["package_root"], ["debian"])
        roots = self.fixture.site.hosts["debian"].resolved_roots(self.identity.home)
        prepare_layout(roots, "package_root")
        shutil.copytree(package, Path(roots["package_root"]) / BUILD)
        archive = prepare_qa(self.fixture.site, BUILD, version=fixtures.tool_identity(),
                             pilot="debian", suites=("cli",), cases=("A01",))
        self.job = self.job / archive.name
        self.job.mkdir(mode=0o700)
        result = self.check_blocked_preflight(self.packet(archive), len(read_json(archive / "round.json")["plan"]),
                                              package_round=True, host_ready=True,
                                              extra_environment={"LURKER_FEATURE_RECEIPTS": "private-input"})
        preflight = read_json(Path(result["bundle"]) / "evidence/preflight.json")
        self.assertFalse(preflight["ready"])
        self.assertIn("LURKER_FEATURE_RECEIPTS", preflight["issues"][0]["problem"])
        self.assertNotIn("private-input", str(preflight))

    def check_blocked_preflight(self, request, planned, *, package_round=False, capacity_ready=True, host_ready=False,
                                expected_retained=False, extra_environment=None):
        observed = {"ready": host_ready, "issues": [] if host_ready else [{"id": "test.preflight", "problem": "controlled blocked preflight"}],
                    "environment": {"HOME": self.identity.home, "PATH": "/usr/bin:/bin"} | (extra_environment or {}),
                    "selected": {"git": self.fixture.fixture.git, "python": sys.executable},
                    "tool_ready": {"git": True, "python": True},
                    "tools": [{"name": "python", "path": sys.executable, "version": sys.version.splitlines()[0],
                               "sha256": sha256_file(Path(sys.executable).resolve())}]}
        with patch("lurker_lab.suites.worker.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker.checkout_capacity", return_value={"ready": capacity_ready}), \
             patch("lurker_lab.suites.worker.HostLock") as lock, \
             patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()), \
             patch("lurker_lab.suites.worker.observe_inputs", return_value=observed) as observe, \
             patch("lurker_lab.suites.worker.checkout_source", side_effect=AssertionError("blocked preflight must not clone")), \
             patch("lurker_lab.suites.worker.execute_case", side_effect=AssertionError("blocked preflight must not execute")):
            lock.return_value.acquire.return_value = {"token": "1" * 32}
            run = execute if package_round else execute_archive
            result = run(request, self.job)
            self.assertEqual(observe.call_args.args[0].tools["python"], request["python"])
            if expected_retained:
                lock.return_value.release.assert_not_called()
            else:
                lock.return_value.release.assert_called_once()
        self.assertEqual((result["status"], result["lock_retained"]), ("INCOMPLETE", expected_retained))
        bundle = Path(result["bundle"])
        if package_round:
            results = read_json(bundle / "report/results.json")
            self.assertEqual(Path(result["report"]), bundle / "report/index.html")
            self.assertCountEqual([row["id"] for row in results["operations"]], ["B05", "B06"])
            self.assertTrue(all(row["status"] == "BLOCKED" for row in results["operations"]))
            planned -= len(results["operations"])
        else:
            results = read_json(bundle / "native" / result["round"] / "reports/1/hosts" / self.identity.host_id / "results.json")
        other = {"NOT RUN": 0, "RUNNING": 0, "NOT APPLICABLE": 0, "ERROR": 0} if package_round else {"MISSING": 0, "INVALID": 0}
        self.assertEqual(results["counts"], {"planned": planned, "PASS": 0, "FAIL": 0, "BLOCKED": planned, **other})
        self.assertTrue(Path(result["report"]).is_file())
        self.assertEqual(read_json(bundle / "host.json")["cleanup"], "retained" if expected_retained else "clean")
        return result

    def test_native_worker_rejects_source_round_before_preflight(self):
        with (patch("lurker_lab.suites.worker.native_identity", return_value=self.identity),
              patch("lurker_lab.suites.worker.HostLock"),
              patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()),
              patch("lurker_lab.suites.worker.observe_inputs", side_effect=AssertionError("unexpected preflight"))):
            with self.assertRaisesRegex(ValueError, "source rounds are historical"):
                execute(self.request, self.job)
            self.assertFalse((self.job / "checkout").exists())

    def test_consistent_hash_relabeling_cannot_replace_the_native_recipe_catalog(self):
        plan, catalog = deepcopy(self.frozen["plan"]), deepcopy(self.frozen["catalog"])
        row = next(item for item in plan["plan"] if item["id"] == "B04")
        recipe = catalog["recipes"].pop(row["recipe_sha256"])
        recipe["parameters"]["backends"].remove("cryfs")
        row["recipe_sha256"] = hashlib.sha256(json_bytes(recipe)).hexdigest()
        catalog["recipes"][row["recipe_sha256"]] = recipe
        inputs = {name: data for name, data in self.frozen["files"].items() if name != "round.json"}
        inputs["catalog.json"] = json_bytes(catalog)
        altered = self.root / "altered"
        freeze_archive(altered, plan, inputs)
        request = self.packet(altered)
        with patch("lurker_lab.suites.worker.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker.HostLock") as lock, \
             patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()), \
             patch("lurker_lab.suites.worker.observe_inputs", side_effect=AssertionError("must reject before native phases")):
            with self.assertRaisesRegex(ValueError, "predefined catalog"):
                execute_archive(request, self.job)
            lock.return_value.release.assert_not_called()

    def test_native_failures_stop_dependencies_but_keep_independent_cases_and_reports(self):
        archive = self.fixture.prepare(identifier="pilot-all-native-failure", host="all", suite="implemented")
        request = self.packet(archive)
        target = self.job / "cargo-target"
        target.mkdir(mode=0o700)
        (target / "native-build-artifact").write_bytes(b"disposable compilation output")
        provider = {'executable': '/native/openssl', 'library': {'path': '/native/libcrypto', 'sha256': '1' * 64, 'version': '3.5.4'}}
        observed = {"ready": True, "issues": [], "environment": {"HOME": self.identity.home, "PATH": "/usr/bin:/bin"},
                    "selected": {"git": self.fixture.fixture.git, "python": sys.executable},
                    "tool_ready": dict.fromkeys(TEST_TOOLS, True),
                    'capabilities': [{'id': 'build.prerequisites', 'status': 'ready'},
                                     {'id': 'file.cms-shared', 'status': 'ready', 'observed': provider},
                                     {'id': 'file.cms-mlkem-768', 'status': 'blocked'}],
                    "tools": [{"name": "python", "path": sys.executable, "version": sys.version.splitlines()[0],
                               "sha256": sha256_file(Path(sys.executable).resolve())}]}
        executed = []
        def native_failure(case, context):
            # A real child supplies a failing first observation. This controls
            # worker scheduling without running product builds or package actions.
            executed.append(case.planned["id"])
            self.assertEqual(context['inputs'].native_providers, {'file.cms-shared': provider})
            self.assertEqual(set(context['assets']), set(LINUX_ASSETS))
            case.command("source-clean", [sys.executable, "-c", "raise SystemExit(17)"], context["inputs"].source,
                         context["inputs"].environment, observe=lambda result: result["exit"] == 0)
        with patch("lurker_lab.suites.worker.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker.checkout_capacity", return_value={"ready": True}), \
             patch("lurker_lab.suites.worker.case_capacity", return_value={"ready": True, "admission_enforced": True}), \
             patch("lurker_lab.suites.worker.HostLock") as lock, \
             patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()), \
             patch("lurker_lab.suites.worker.observe_inputs", return_value=observed), \
             patch("lurker_lab.suites.worker.execute_case", side_effect=native_failure):
            lock.return_value.acquire.return_value = {"token": "1" * 32}
            result = execute_archive(request, self.job)
            lock.return_value.release.assert_called_once()
        self.assertEqual(executed, ["B01", "B02", "B03", "B04"])
        results = read_json(Path(result["bundle"]) / "native" / result["round"] / "reports/1/hosts/debian/results.json")
        self.assertEqual((result["status"], results["counts"]["FAIL"], results["counts"]["BLOCKED"]), ("FAIL", 4, 31))
        for identifier in ("S03", "S04", "S06", "S07"):
            storage = next(read_json(path) for path in (Path(result["bundle"]) / "cases").glob("*.json")
                           if read_json(path)["key"].split("/")[1] == identifier)
            self.assertEqual((storage["status"], storage["reason"]), ("BLOCKED", "dependency"))
        self.assertFalse(result["lock_retained"])
        self.assertFalse(target.exists())
        retirement = read_json(Path(result["bundle"]) / "evidence/build-target-retirement.json")
        self.assertEqual(retirement, {"schema": 1, "clean": True, "status": "removed"})
        phase_retirement = read_json(Path(result["bundle"]) / "evidence/source-target-retirement.json")
        self.assertEqual(phase_retirement, {"schema": 1, "clean": True, "status": "removed"})
        temporary = read_json(Path(result["bundle"]) / "evidence/build-temporary.json")["temporary"]
        self.assertEqual(Path(temporary["path"]).parent, Path(self.identity.home) / "lurker-lab/tmp")
        self.assertLessEqual(len(Path(temporary["path"]).name), 10)
        self.assertFalse(Path(temporary["path"]).exists())
        self.assertEqual(read_json(Path(result["bundle"]) / "evidence/build-temporary-retirement.json"),
                         {"schema": 1, "clean": True, "status": "removed"})

    def test_unexpected_tool_failure_publishes_a_terminal_error_without_claiming_cleanup(self):
        request = self.root / "private-request.json"
        atomic_json(request, self.request)
        with patch.object(sys, "argv", ["worker", str(request), str(self.job)]), \
             patch("lurker_lab.suites.worker.execute", side_effect=RuntimeError("native control fault")), \
             patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(main(), 1)
        result = read_json(self.job / "terminal.json")
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["lock_retained"])

    def test_a_blocked_case_capability_keeps_independent_native_actions_and_both_report_causes(self):
        observed = {'ready': True, 'issues': [], 'environment': {'HOME': self.identity.home, 'PATH': '/usr/bin:/bin'},
                    'selected': {'git': self.fixture.fixture.git, 'python': sys.executable},
                    'tool_ready': dict.fromkeys(TEST_TOOLS, True), 'tools': [],
                    'capabilities': [{'id': 'fixture.provider', 'status': 'blocked'}]}
        executed = []

        def native_failure(case, context):
            executed.append(case.planned['id'])
            case.command('source-clean', [sys.executable, '-c', 'raise SystemExit(17)'], context['inputs'].source,
                         context['inputs'].environment, observe=lambda result: result['exit'] == 0)

        with patch('lurker_lab.suites.worker.native_identity', return_value=self.identity), \
             patch('lurker_lab.suites.worker.checkout_capacity', return_value={'ready': True}), \
             patch('lurker_lab.suites.worker.case_capacity', return_value={'ready': True, 'admission_enforced': True}), \
             patch('lurker_lab.suites.worker.HostLock') as lock, \
             patch('lurker_lab.suites.worker.tools_identity', return_value=fixtures.tool_identity()), \
             patch('lurker_lab.suites.worker.observe_inputs', return_value=observed), \
             patch('lurker_lab.suites.worker.required_capabilities', side_effect=lambda recipe: {'fixture.provider'} if recipe['id'] == 'B01' else set()), \
             patch('lurker_lab.suites.worker.execute_case', side_effect=native_failure):
            lock.return_value.acquire.return_value = {'token': '1' * 32}
            result = execute_archive(self.request, self.job)
            lock.return_value.release.assert_called_once()
        results = read_json(Path(result['bundle']) / 'native' / result['round'] / 'reports/1/hosts/debian/results.json')
        self.assertEqual(executed, ['B02', 'B03', 'B04'])
        self.assertEqual((result['status'], results['counts']['FAIL'], results['counts']['BLOCKED']), ('FAIL', 3, 5))
        blocked = next(item for item in results['cases'] if '/B01/' in item['key'])
        self.assertEqual((blocked['status'], blocked['reason'], blocked['first_step']), ('BLOCKED', 'setup', None))

    def ready_observation(self):
        return {"ready": True, "issues": [], "environment": {"HOME": self.identity.home, "PATH": "/usr/bin:/bin"},
                "selected": {"git": self.fixture.fixture.git, "python": sys.executable},
                "tool_ready": dict.fromkeys(TEST_TOOLS, True), "tools": [], "capabilities": [{"id": "build.prerequisites", "status": "ready"}]}

    def test_build_capacity_blocks_only_large_cases_and_keeps_independent_script_tests(self):
        from lurker_lab.suites.planning.capacity import GIB
        from lurker_lab.suites.classification import case_path

        executed = []

        def volume(path):
            return {"path": str(path), "measured_at": str(path), "filesystem_device": 1,
                    "total_bytes": 16 * GIB, "used_bytes": 14 * GIB, "free_bytes": 2 * GIB}

        def script_failure(case, context):
            executed.append(case.planned["id"])
            environment = context["inputs"].environment
            self.assertEqual(Path(environment["TMPDIR"]).parent, Path(self.identity.home) / "lurker-lab/tmp")
            self.assertLessEqual(len(Path(environment["TMPDIR"]).name), 10)
            self.assertEqual(Path(environment["TMPDIR"]).stat().st_mode & 0o777, 0o700)
            case.command("source-clean", [sys.executable, "-c", "raise SystemExit(17)"], context["inputs"].source,
                         environment, observe=lambda result: result["exit"] == 0)

        with patch("lurker_lab.suites.worker.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker.HostLock"), \
             patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()), \
             patch("lurker_lab.suites.worker.observe_inputs", return_value=self.ready_observation()), \
             patch("lurker_lab.common.capacity.volume", side_effect=volume), \
             patch("lurker_lab.suites.worker.execute_case", side_effect=script_failure):
            result = execute_archive(self.request, self.job)
        self.assertEqual(executed, ["B03"])
        bundle = Path(result["bundle"])
        results = read_json(bundle / "native" / result["round"] / "reports/1/hosts/debian/results.json")
        self.assertEqual((results["counts"]["FAIL"], results["counts"]["BLOCKED"], results["counts"]["INVALID"]), (1, 7, 0))
        self.assertTrue(read_json(bundle / "evidence/checkout-capacity.json")["ready"])
        for identifier in ("B01", "B02", "B04"):
            row = next(row for row in self.frozen["plan"]["plan"] if row["id"] == identifier)
            receipt = read_json(bundle / case_path(row["key"]))
            self.assertEqual((receipt["status"], receipt["reason"]), ("BLOCKED", "setup"))
            [capacity_path] = (name for name in receipt["evidence"] if name.endswith("-capacity.json"))
            capacity = read_json(bundle / capacity_path)
            filesystem = capacity["filesystems"]["1"]
            self.assertFalse(capacity["ready"])
            self.assertEqual(filesystem["free_bytes"], 2 * GIB)
            self.assertGreater(filesystem["required_bytes"], filesystem["free_bytes"])
            self.assertIn("work", filesystem["paths"])
        self.assertFalse(result["lock_retained"])

    def capacity_round(self):
        from dataclasses import replace

        ubuntu = replace(self.identity, host_id="ubuntu", distribution="ubuntu", distribution_release="26.04",
                         home=str(self.root / "ubuntu-home"), machine="f" * 64)
        archive = self.fixture.prepare(identifier="pilot-capacity-isolation", host="all")
        request = self.packet(archive)
        request2 = request | {"host": read_json(archive / "inventory.json")["hosts"]["ubuntu"],
                              "identity": ubuntu.record(), "token": "2" * 32}
        return archive, ((self.identity, request), (ubuntu, request2))

    def test_capacity_shortfall_does_not_stop_the_other_host_in_the_round(self):
        from lurker_lab.suites.planning.capacity import GIB
        from lurker_lab.suites.classification import case_path
        from lurker_lab.suites.collection import ingest
        from lurker_lab.common.commands import utc_now, utc_text
        from lurker_lab.suites.reports.publication import publish_snapshot

        archive, workers = self.capacity_round()
        frozen = verify_archive(archive)
        plan = frozen["plan"]
        launched, transfers = [], {}
        for identity, request in workers:
            host = identity.host_id
            free = (2 if host == "debian" else 16) * GIB
            observed = self.ready_observation()
            observed["environment"]["HOME"] = identity.home
            job = self.job / host
            job.mkdir(mode=0o700)

            def run_control(case, context):
                if case.planned["id"] != "B01":
                    case.block("setup", {"control": "only B01 has a test input"})
                launched.append(host)
                case.command("source-clean", [sys.executable, "-c", "raise SystemExit(17)"],
                             context["inputs"].source, context["inputs"].environment,
                             observe=lambda native: native["exit"] == 0)

            def volume(path):
                return {"path": str(path), "measured_at": str(path), "filesystem_device": 1,
                        "total_bytes": 32 * GIB, "used_bytes": 32 * GIB - free, "free_bytes": free}

            module = "lurker_lab.suites.worker."
            with patch(module + "native_identity", return_value=identity), patch(module + "HostLock") as lock, \
                 patch(module + "tools_identity", return_value=fixtures.tool_identity()), \
                 patch(module + "observe_inputs", return_value=observed), \
                 patch("lurker_lab.common.capacity.volume", side_effect=volume), \
                 patch(module + "execute_case", side_effect=run_control):
                result = execute_archive(request, job)
                lock.return_value.release.assert_called_once()
            bundle = Path(result["bundle"])
            transfers[host] = ingest(archive, plan, frozen["plan_sha256"], host, bundle)
            self.assertEqual(transfers[host]["transfer"], "verified")
            key = next(row["key"] for row in plan["plan"] if row["host"] == host and row["id"] == "B01")
            case = read_json(bundle / case_path(key))
            [path] = (name for name in case["evidence"] if name.endswith("-capacity.json"))
            capacity = read_json(bundle / path)["filesystems"]["1"]
            self.assertEqual((capacity["free_bytes"], capacity["ready"]), (free, host == "ubuntu"))
            if host == "debian":
                self.assertGreater(capacity["required_bytes"], free)
                self.assertEqual((case["status"], case["reason"]), ("BLOCKED", "setup"))

        inputs = [transfers.get(host, {"host": host, "manifest_sha256": None, "transfer": "missing", "reason": "no-host"})
                  for host in plan["hosts"]]
        report = publish_snapshot(archive, inputs, utc_text(utc_now()))
        self.assertEqual(launched, ["ubuntu"])
        hosts = {row["host"]: row["counts"] for row in report["hosts"]}
        self.assertEqual((hosts["debian"]["BLOCKED"], hosts["ubuntu"]["FAIL"]), (8, 1))
        self.assertEqual((report["verdict"], report["counts"]["INVALID"]), ("FAIL", 0))

    def test_low_space_at_finalization_does_not_suppress_the_package_restore_case(self):
        executed = []
        target = self.job / "cargo-target"
        original_umask = os.umask(0o002)
        self.addCleanup(os.umask, original_umask)

        def admission(roots, job, environment, host_id, recipe):
            final = recipe["phase"] == "finalize"
            return {"ready": not final, "admission_enforced": not final}

        def scripted_control(case, context):
            # Synthetic observations test scheduling only; no product acceptance.
            executed.append(case.planned["id"])
            if case.planned["id"] in {"B01", "B02", "B04"}:
                self.assertEqual(target.stat().st_mode & 0o777, 0o700)
            if case.planned["id"] == "B04":
                self.assertFalse((target / "checked").exists())
            if case.planned["id"] == "B01":
                (target / "checked").touch()
            case.artifact_sha256 = context["inputs"].product["sha256"]
            if case.planned["id"] == "B05":
                name = case.prefix + "-scheduling-control.deb"
                package = case.result_root / "evidence" / name
                package.write_bytes(b"test package")
                case.artifact_sha256 = sha256_file(package)
                case.evidence.append("evidence/" + name)
                inventory = {"usr/bin/lurker": {"sha256": "0" * 64, "executable": True}}
                context["state"]["candidate"] = {
                    "path": package, "sha256": case.artifact_sha256, "bytes": package.stat().st_size,
                    "version": "0.1.0", "files": inventory,
                }
                context["state"]["installed"] = {"sha256": case.artifact_sha256, "files": inventory}
            kind = case.recipe["artifact_kind"]
            if kind != "none" and not any(item["kind"] == kind for item in context["state"]["artifacts"]):
                context["state"]["artifacts"].append({"name": "scheduling-control-" + kind, "kind": kind,
                                                       "sha256": case.artifact_sha256, "bytes": 1})
            for assertion in case.recipe["assertions"]:
                value = assertion["expected"]
                if assertion["comparison"] == "integer-range":
                    value = value["min"]
                case.check(assertion["id"], value)

        with patch("lurker_lab.suites.worker.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker.HostLock") as lock, \
             patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()), \
             patch("lurker_lab.suites.worker.observe_inputs", return_value=self.ready_observation()), \
             patch("lurker_lab.suites.worker.checkout_capacity", return_value={"ready": True}), \
             patch("lurker_lab.suites.worker.case_capacity", side_effect=admission), \
             patch("lurker_lab.suites.worker.execute_case", side_effect=scripted_control):
            result = execute_archive(self.request, self.job)
            lock.return_value.release.assert_called_once()
        self.assertEqual(executed, ["B01", "B02", "B03", "B04", "B05", "E01", "S01", "B06"])
        results = read_json(Path(result["bundle"]) / "native" / result["round"] / "reports/1/hosts/debian/results.json")
        self.assertEqual(results["counts"]["PASS"], 8)
        self.assertEqual(result["status"], "PASS")
        native = Path(result["bundle"]) / "native" / result["round"]
        manifest = publish_candidates(native, 1)
        entry = load_candidates(manifest)["packages"]["debian"]
        self.assertEqual(entry["package"]["product_commit"], self.frozen["plan"]["product_commit"])
        self.assertEqual(candidate_bytes(native, "debian", entry), b"test package")
        later = prepare_pilot(self.fixture.site, self.fixture.source, "HEAD", "debian",
                              version=fixtures.tool_identity(), suite=("file", "smoke"), case_keys=("S01",),
                              candidate_manifest=manifest)
        later_plan = verify_archive(later)
        self.assertEqual(later_plan["plan"]["schema"], 2)
        self.assertEqual(read_json(later / "fixtures.json")["payloads"], {})
        self.assertEqual([row["id"] for row in later_plan["plan"]["plan"]], ["S01"])
        self.assertEqual(later_plan["plan"]["plan"][0]["requires"], [])
        saved_name = Path(entry["package"]["path"]).name
        self.assertEqual(later_plan["files"]["candidates/debian/" + saved_name], b"test package")
        later_job = self.root / "later-job"
        later_job.mkdir(mode=0o700)

        def use_candidate(case, context):
            self.assertEqual(case.planned["id"], "S01")
            case.artifact_sha256 = context["state"]["installed"]["sha256"]
            for assertion in case.recipe["assertions"]:
                expected = assertion["expected"]
                case.check(assertion["id"], expected["min"] if assertion["comparison"] == "integer-range" else expected)

        with (patch("lurker_lab.suites.worker.native_identity", return_value=self.identity),
              patch("lurker_lab.suites.worker.HostLock"),
              patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()),
              patch("lurker_lab.suites.worker.observe_inputs", return_value=self.ready_observation()),
              patch("lurker_lab.suites.worker.checkout_capacity", return_value={"ready": True}),
              patch("lurker_lab.suites.worker.case_capacity", side_effect=admission),
              patch("lurker_lab.suites.packages.candidate_installation.observe_files",
                    return_value={"bytes_match": True, "admin_owned": True}),
              patch("lurker_lab.suites.packages.candidate_installation.native_install") as install,
              patch("lurker_lab.suites.worker.execute_case", side_effect=use_candidate) as product_case):
            repeat = execute_archive(self.packet(later), later_job)
        install.assert_not_called()
        product_case.assert_called_once()
        self.assertEqual(repeat["status"], "PASS")

        archive_file = native / "hosts" / "debian" / entry["host_manifest_sha256"] / entry["package"]["path"]
        archive_file.unlink()
        unavailable = prepare_pilot(self.fixture.site, self.fixture.source, "HEAD", "debian",
                                    version=fixtures.tool_identity(), suite="smoke", candidate_manifest=[manifest])
        inputs = read_json(unavailable / "candidate-inputs.json")
        self.assertIn("problem", inputs["hosts"]["debian"])
        self.assertFalse((unavailable / "candidates").exists())

    def test_uncertain_source_target_removal_blocks_release_without_retrying_removal(self):
        def script_failure(case, context):
            case.command("source-clean", [sys.executable, "-c", "raise SystemExit(17)"], context["inputs"].source,
                         context["inputs"].environment, observe=lambda result: result["exit"] == 0)

        def retirement(job, *, eligible):
            return {"schema": 1, "clean": False, "status": "retained", "reason": "cleanup-unavailable" if eligible else "native-resources-retained"}

        with patch("lurker_lab.suites.worker.native_identity", return_value=self.identity), \
             patch("lurker_lab.suites.worker.HostLock") as lock, \
             patch("lurker_lab.suites.worker.tools_identity", return_value=fixtures.tool_identity()), \
             patch("lurker_lab.suites.worker.observe_inputs", return_value=self.ready_observation()), \
             patch("lurker_lab.suites.worker.checkout_capacity", return_value={"ready": True}), \
             patch("lurker_lab.suites.worker.case_capacity", return_value={"ready": True, "admission_enforced": True}), \
             patch("lurker_lab.suites.worker.execute_case", side_effect=script_failure) as dispatched, \
             patch("lurker_lab.suites.worker.retire_build_target", side_effect=retirement) as removal:
            result = execute_archive(self.request, self.job)
            lock.return_value.release.assert_not_called()
        self.assertEqual(dispatched.call_count, 3)
        self.assertEqual([call.kwargs["eligible"] for call in removal.call_args_list], [True, False])
        self.assertTrue(result["lock_retained"])
        self.assertEqual(read_json(Path(result["bundle"]) / "host.json")["retained"], ["source-build-target"])


class NativeToolScopeTests(unittest.TestCase):
    def test_release_build_requires_jextract_only_for_dragonfly_cryptomator(self):
        recipe = {"host": "dragonflybsd", "operation": "release-build", "parameters": {"backends": ["cryptomator"]}}
        self.assertIn("jextract", required_tools(recipe))
        self.assertNotIn("jextract", required_tools(recipe | {"host": "freebsd"}))
        recipe["parameters"]["backends"] = ["cryfs"]
        self.assertNotIn("jextract", required_tools(recipe))

    def test_cpp_only_release_does_not_depend_on_go_or_java(self):
        recipe = {"host": "netbsd", "operation": "release-build", "parameters": {"backends": ["cgd", "cryfs"]}}
        self.assertNotIn("go", required_tools(recipe))
        self.assertNotIn("java", required_tools(recipe))
        recipe["parameters"]["backends"] = ["gocryptfs", "cryptomator"]
        self.assertTrue({"go", "java", "maven"}.issubset(required_tools(recipe)))
        recipe["host"] = "macos"
        self.assertTrue({"uv", "pkg-config"}.issubset(required_tools(recipe)))

    def test_openbsd_requires_the_native_uv_tool_for_the_cryfs_release_stage(self):
        recipe = {"host": "openbsd", "operation": "release-build", "parameters": {"backends": ["softraid", "cryfs"]}}
        self.assertTrue({"uv", "pkg-config"} <= required_tools(recipe))
        self.assertNotIn("uv", required_tools(recipe | {"parameters": {"backends": ["softraid"]}}))


class PackagePilotTests(unittest.TestCase):
    def test_debian_smoke_validates_on_worker_with_no_checkout(self):
        from lurker_lab.suites.qa_planner import prepare_qa
        control = NativeWorkerControlTests()
        control.setUp()
        self.addCleanup(control.doCleanups)
        release(control.fixture.site.roots["package_root"])
        archive = prepare_qa(control.fixture.site, BUILD, version=fixtures.tool_identity(),
                             pilot="debian", suites=["smoke"])
        self.assertEqual(archive.parent.name, "pilots")
        self.assertEqual(set(read_json(archive / "packages.json")), {"debian"})
        self.assertFalse((archive / "source.bundle").exists())
        rows = read_json(archive / "round.json")["plan"]
        self.assertEqual({row["id"] for row in rows}, {"B05", "B06", "S01", "E01"})
        control.check_blocked_preflight(control.packet(archive), 4, host_ready=True, package_round=True)
