"""Exercise the installed-product stop protocol without a product or a remote host."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.common.transport.guest_reboot import owner_record
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.abort import abort_round, release_idle, stop_requested, stopping
from lurker_lab.suites.cli import main
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.qa_planner import prepare_qa
from lurker_lab.suites.reports.publication import publish_snapshot, replay_snapshot
from lurker_lab.suites.reports.report_archive import read_revision
from lurker_lab.suites.reports.verify_package import verify_package
from release_fixture import BUILD, release
from test_planner import tool_identity


class AbortTests(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = parent / "site.toml"
        self.config.write_bytes((Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml").read_bytes())
        self.site = load_site(self.config)
        self.package = release(self.site.roots["package_root"], ["debian"])
        self.root = prepare_qa(self.site, BUILD, version=tool_identity(), pilot="debian", suites=("cli",), cases=("A01",))
        self.launch = self.root / "launch"
        self.local = self.launch / "debian"
        self.launch.mkdir(mode=0o700)
        self.local.mkdir(mode=0o700)
        self.frozen = verify_archive(self.root)

    def test_abort_before_dispatch_never_launches_even_on_collect(self):
        args = ["--config", str(self.config), "--round", self.root.name]
        with (patch("subprocess.Popen", side_effect=AssertionError("unexpected process")),
              redirect_stdout(StringIO()) as output):
            self.assertEqual(main(["abort", *args]), 2)
            first = replay_snapshot(self.root)
            self.assertEqual(main(["abort", *args]), 2)
            self.assertEqual(first, replay_snapshot(self.root))
            self.assertEqual(main(["collect", *args]), 2)
        self.assertIn("qualification_report=", output.getvalue())
        self.assertTrue(first["interrupted"])
        self.assertTrue(all(row["reason"] == "round-aborted" for row in first["cases"] + first["operations"]))
        self.assertEqual(first["counts"]["NOT RUN"], first["counts"]["planned"])
        self.assertEqual(replay_snapshot(self.root)["counts"], first["counts"])
        self.assertFalse((self.package / (".using-" + self.root.name)).exists())
        audit = read_revision(self.root, self.frozen["plan"], self.frozen["plan_sha256"], 1)
        self.assertTrue(all(row["status"] == "NOT RUN" for row in audit["cases"]))
        report = self.root / "reports/1/report"
        self.assertEqual(verify_package(report)["round"], self.root.name)
        self.assertIn("Partial report", (report / "index.html").read_text())
        self.assertFalse((self.local / "launch-intent.json").exists())

    def test_host_pause_and_resume_are_delivered_through_the_original_worker_zip(self):
        from lurker_lab.suites.control import deliver_pause, request_action

        job = self.site.output_root / "native" / self.root.name
        job.mkdir(mode=0o700, parents=True)
        plan = self.frozen["plan"]
        request = dict(round=self.root.name, host={"id": "debian"}, identity={"host_id": "debian"},
                       python=sys.executable, token="a" * 32, plan_sha256=self.frozen["plan_sha256"],
                       tools_path=str(self.root / "tools.zip"), tools_sha256=sha256_file(self.root / "tools.zip"))
        atomic_json(job / "request.json", request)
        intent = {"request_sha256": sha256_file(job / "request.json")}
        atomic_json(job / "claim.json", intent | dict(token=request["token"], module="lurker_lab.suites.worker",
                                                       tools_sha256=request["tools_sha256"]))
        atomic_json(self.local / "launch-intent.json", intent)

        def send(python, script, args, timeout):
            return subprocess.run([python, "-ISB", "-c", script, *args], check=True, capture_output=True, timeout=timeout)

        transport = SimpleNamespace(host=self.site.hosts["debian"], python=send)
        for action in ("pause", "resume"):
            record = request_action(self.launch, plan, "debian", action)
            deliver_pause(transport, request, intent | {"job_root": str(job)}, self.local, plan)
            self.assertEqual(read_json(self.local / "control-sent.json"), record)
            self.assertEqual(read_json(job / "pause.json")["action"], action)

    def test_single_host_abort_preserves_the_other_host_in_the_same_report(self):
        from dataclasses import replace
        from lurker_lab.suites.control import request_action
        from lurker_lab.suites.coordinator import collect_round

        site = replace(self.site, hosts={key: self.site.hosts[key] for key in ("debian", "ubuntu")})
        root = prepare_qa(site, BUILD, version=tool_identity(), pilot="all", cases=("S01",))
        request_action(root / "launch", read_json(root / "round.json"), "debian", "abort")
        with patch("lurker_lab.suites.coordinator.contacts") as contacts:
            contacts.return_value = (["ubuntu"], lambda *args, **kwargs: (None, "missing prerequisite"))
            result = collect_round(root, site, wait=True)
            self.assertEqual(list(contacts.call_args.args[1]), ["ubuntu"])
        self.assertEqual(result, replay_snapshot(root))
        self.assertTrue(result["interrupted"])
        self.assertEqual({r["host"]: r["status"] for r in result["cases"]},
                         {"debian": "NOT RUN", "ubuntu": "BLOCKED"})

    def test_notify_active_worker_before_waiting_for_collector_and_keep_its_report(self):
        job = self.site.output_root / "native" / self.root.name
        job.mkdir(mode=0o700, parents=True)
        plan = self.frozen["plan"]
        request = dict(round=self.root.name, host={"id": "debian"}, identity={"host_id": "debian"},
                       python=sys.executable, token="a" * 32, plan_sha256=self.frozen["plan_sha256"],
                       tools_path=str(self.root / "tools.zip"), tools_sha256=sha256_file(self.root / "tools.zip"))
        for folder in (job, self.local):
            atomic_json(folder / "request.json", request)
        intent = {"request_sha256": sha256_file(job / "request.json")}
        atomic_json(job / "claim.json", intent | dict(token=request["token"], module="lurker_lab.suites.worker",
                                                       tools_sha256=request["tools_sha256"]))
        atomic_json(self.local / "launch-intent.json", intent)
        atomic_json(self.local / "dispatch.json", intent | {"job_root": str(job)})
        sent = Event()

        def send(python, code, args, timeout):
            result = subprocess.run([python, "-IB", "-c", code, *args], check=True, capture_output=True, timeout=timeout)
            sent.set()
            return result

        remote = SimpleNamespace(host=self.site.hosts["debian"], python=send)
        with (patch("lurker_lab.common.transport.ssh.SSH", return_value=remote),
              ThreadPoolExecutor(max_workers=1) as pool):
            with collection_lock(self.launch):
                worker = pool.submit(abort_round, self.root, self.site)
                self.assertTrue(sent.wait(15))
                self.assertTrue(stopping(self.launch, plan))
                self.assertTrue(stop_requested(job, request))
                self.assertFalse(worker.done())
                pending = dict(host="debian", manifest_sha256=None, transfer="pending", reason="round-aborted")
                report = publish_snapshot(self.root, [pending], plan["created"], interrupted=True)
            self.assertEqual(report, worker.result(timeout=15))
        self.assertEqual(report["revision"], 1)
        atomic_json(self.launch / "abort.json", {"round": "another"})
        with self.assertRaisesRegex(ValueError, "different round"):
            stopping(self.launch, plan)

    def test_collection_shares_the_publication_lock_with_interrupted_workers(self):
        from threading import Lock
        from lurker_lab.suites.coordinator import collect_host

        guard = Lock()
        atomic_json(self.launch / "abort.json", dict(schema=1, round=self.root.name,
                                                     plan_sha256=self.frozen["plan_sha256"]))
        host = self.site.hosts["debian"]
        with patch("lurker_lab.suites.interrupted.collect_interrupted") as handler:
            collect_host(self.root, self.frozen, host, None, {"status": "stopped"}, publication_lock=guard)
        handler.assert_called_once_with(self.root, self.frozen, host, None, guard)

    def test_older_worker_preserves_the_verified_prefix_and_marks_the_missing_case(self):
        from lurker_lab.suites.bundles import publish_manifest
        from lurker_lab.suites.cases import Case
        from lurker_lab.suites.interrupted import finish_interrupted, interrupted_rows
        from lurker_lab.suites.planning.execution_order import execution_order
        from lurker_lab.suites.reports.native_report import publish_host_report
        from lurker_lab.common.commands import utc_now, utc_text

        plan, stamp = self.frozen["plan"], self.frozen["plan_sha256"]
        recipes = self.frozen["catalog"]["recipes"]
        rows = execution_order(plan["plan"], recipes)
        first, active = rows[0], rows[1]
        work = self.root / "control"
        facts = work / "facts"
        identity = dict(system="Linux", release="native", uid=1001, arch="x86_64", boot="test-boot")
        package = read_json(self.root / "packages.json")["debian"]
        recipe = recipes[first["recipe_sha256"]]
        case = Case(plan, first, recipe, stamp, facts, work / "work", package["sha256"])
        case.run(lambda c: [c.check(step["id"], step["expected"]) for step in recipe["assertions"]])
        atomic_json(facts / "evidence/preflight.json", dict(identity=identity, tools=[]))
        current = dict(key=active["key"], recipe_sha256=active["recipe_sha256"], plan_sha256=stamp)
        progress = dict(round=plan["round"], host="debian", planned=len(rows), completed=1,
                        last_key=first["key"], current_key=active["key"], updated=utc_text(utc_now()))
        marker = facts / "evidence/interruption.json"
        atomic_json(marker, dict(progress=progress, current=current | {"plan_sha256": "0" * 64}))
        with self.assertRaisesRegex(ValueError, "position"):
            interrupted_rows(self.frozen, "debian", publish_manifest(facts, self.root.name, "debian", stamp))
        atomic_json(marker, dict(progress=progress, current=current))
        bundle = publish_manifest(facts, self.root.name, "debian", stamp)
        finish_interrupted(self.frozen, "debian", dict(identity=identity), bundle, work)
        report = publish_host_report(self.root, "debian", facts, work / "bundle", utc_text(utc_now()))["results"]
        self.assertEqual(report["counts"]["ERROR"], 1)
        self.assertTrue(report["interrupted"])
        self.assertEqual([op["status"] for op in report["operations"]], ["PASS", "NOT RUN"])
        interrupted = next(row for row in report["cases"] if row["key"] == active["key"])
        self.assertEqual(interrupted["reason"], "RESULT_ABSENT")
        self.assertIsNone(interrupted["receipt_sha256"])

    def test_prepared_lock_requires_the_matching_owner_and_no_launch_intent(self):
        plan = self.frozen["plan"]
        identity = Identity("debian", "Linux", "x86_64", "6", "debian", "13", 101, "/tmp", "e" * 64,
                            "control-boot", "/usr/bin/sudo")
        request = dict(round=self.root.name, identity=identity.record(), token="a" * 32)
        atomic_json(self.local / "owner.json", request)
        with patch("lurker_lab.common.lock.HostLock") as constructor:
            lock = constructor.return_value
            owner = owner_record(identity, request["token"], self.root.name)
            lock.inspect.return_value = owner | {"token": "b" * 32}
            with self.assertRaisesRegex(ValueError, "Another operation"):
                release_idle(self.local, None, identity, plan)
            lock.release.assert_not_called()
            lock.inspect.return_value = owner
            self.assertFalse(release_idle(self.local, None, identity, plan)["lock_retained"])
            atomic_json(self.local / "launch-intent.json", {})
            with self.assertRaisesRegex(ValueError, "dispatched"):
                release_idle(self.local, None, identity, plan)
            lock.release.assert_called_once()
