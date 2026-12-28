import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lurker_build.center import history, hosts
from lurker_build.common import control
from lurker_build.common.records import atomic_json, sha256_file
from lurker_build.common.source import private_directory
from lurker_build.common.transport.collection_lock import collection_lock


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.temp / "site.toml"
        self.config.write_text(
            f'output_root = "{self.temp}/data"\nparallel_hosts = 2\n[defaults]\nbuild_jobs = 2\n[hosts]\n'
        )
        self.site = hosts.edit(self.config, "add", "debian", {"ssh": "builder"})
        self.root = private_directory(self.site.roots["build_root"] / ("build-20260601T110000Z-" + "a" * 32))
        self.job = self.root.name + ":debian"
        self.folder = private_directory(self.root / "hosts/debian")
        self.plan = {
            "schema": 1,
            "worker_module": "lurker_build.engine.worker",
            "operation": self.root.name,
            "created": "2026-06-01T11:00:00Z",
            "version": "1.0.0",
            "product": {"commit": "c" * 40},
            "controls": [],
            "hosts": {"debian": {"id": "debian", "ssh": "builder", "tools": {"secret": "invisible"}}},
        }
        self.save_plan()

    def save_plan(self):
        atomic_json(self.root / "plan.json", self.plan)
        atomic_json(self.root / "plan-sha256.json", {"sha256": sha256_file(self.root / "plan.json")})

    def item(self):
        items, warnings = history.jobs(self.site)
        self.assertFalse(warnings)
        self.assertEqual(len(items), 1)
        self.assertNotIn("invisible", json.dumps(items))
        return items[0]

    def test_lock_lifetime_and_acknowledged_controls_survive_client_restarts(self):
        self.assertEqual(self.item()["status"], "INTERRUPTED")
        self.assertFalse((self.root / ".collector.lock").exists())
        with collection_lock(self.root):
            self.assertEqual(self.item()["status"], "QUEUED")
            atomic_json(
                self.folder / "state.json",
                {"status": "RUNNING", "current": 2, "total": 7, "detail": "Compile"},
            )
            self.assertEqual(self.item()["current"], 2)
            self.assertEqual(self.item()["actions"], ["pause", "abort"])
            control.deliver(self.folder, {"action": "pause", "sequence": 1})
            self.assertEqual(self.item()["status"], "PAUSING")
            control.Control(self.folder).update()
            self.assertEqual(self.item()["status"], "PAUSED")
            self.assertEqual(self.item()["actions"], ["resume", "abort"])
            control.deliver(self.folder, {"action": "resume", "sequence": 2})
            self.assertEqual(self.item()["status"], "RESUMING")
            control.Control(self.folder).update()
            self.assertEqual(self.item()["status"], "RUNNING")
            control.deliver(self.folder, {"action": "abort", "sequence": 3})
            self.assertEqual(self.item()["status"], "ABORTING")
            self.assertEqual(self.item()["actions"], [])
            atomic_json(self.folder / "state.json", {"status": "PASS"})
        self.assertEqual(self.item()["actions"], ["collect"])

    def test_older_workers_only_offer_observation_and_collection(self):
        del self.plan["worker_module"]
        self.save_plan()
        with collection_lock(self.root):
            self.assertEqual(self.item()["actions"], [])
            self.assertEqual(self.item()["status"], "RUNNING")
            self.assertIn("older worker", self.item()["detail"])
        self.assertEqual(self.item()["actions"], ["collect"])

    def test_authoritative_results_and_uncertain_dispatch(self):
        atomic_json(self.folder / "state.json", {"status": "RUNNING"})
        result = {
            "status": "FAIL",
            "problem": "token=private",
            "stages": [{"status": "PASS"}, {"status": "FAIL"}],
        }
        atomic_json(self.root / "results.json", {"operation": self.root.name, "hosts": {"debian": result}})
        self.assertEqual(self.item()["status"], "FAIL")
        self.assertEqual(self.item()["current"], 1)
        self.assertEqual(self.item()["actions"], ["retry"])
        self.assertNotIn("private", self.item()["problem"])
        atomic_json(self.folder / "progress.json", {"intent": True})
        self.assertEqual(self.item()["actions"], ["collect"])
        atomic_json(self.folder / "collected.json", result)
        self.assertEqual(self.item()["actions"], ["retry"])
        self.site = hosts.edit(self.config, "remove", "debian", {})
        self.assertEqual(self.item()["actions"], [])

    def test_refresh_reuses_only_unchanged_reports_and_rechecks_dispatch_state(self):
        path = self.root / "results.json"
        result = {"status": "FAIL", "problem": "build failed"}
        record = {"operation": self.root.name, "hosts": {"debian": result}}
        atomic_json(path, record)
        with patch.object(history, "bounded_regular_file", wraps=history.bounded_regular_file) as read:
            self.assertEqual(self.item()["actions"], ["retry"])
            atomic_json(self.folder / "progress.json", {"lock": True})
            self.assertEqual(self.item()["actions"], ["collect"])
            self.assertEqual(sum(call.args[0] == path for call in read.call_args_list), 1)
        result.update(status="PASS", problem="", package={"path": "debian/package.deb"})
        atomic_json(path, record)
        self.assertEqual(self.item()["status"], "PASS")
        self.assertEqual(self.item()["package"], "debian/package.deb")
        path.write_text("{}")
        items, warnings = history.jobs(self.site)
        self.assertEqual(items, [])
        self.assertIn("differ", warnings[0])
        path.unlink()
        self.assertEqual(self.item()["status"], "INTERRUPTED")

    def test_completed_progress_counts_only_the_targets_actual_stages(self):
        for controls, mac, other in (([], 1, 2), (["B01", "B02", "B03", "R05"], 3, 4)):
            result = {"status": "PASS"}
            self.assertEqual(history.progress({}, result, controls, "macos"), (mac, mac))
            self.assertEqual(history.progress({}, result, controls, "freebsd"), (other, other))
            result.update(status="FAIL", stages=[{"status": "FAIL"}])
            self.assertEqual(history.progress({}, result, controls, "macos"), (0, mac))

    def test_history_validates_metadata_without_accessing_archived_bundles(self):
        self.assertEqual(self.item()["id"], self.job)
        self.plan["version"] = "other"
        atomic_json(self.root / "plan.json", self.plan)
        items, warnings = history.jobs(self.site)
        self.assertEqual(items, [])
        self.assertIn("changed", warnings[0])
        with self.assertRaises(ValueError):
            history.log_page(self.site, self.job)

    def test_follow_drains_large_appends_once_and_stops_when_this_host_finishes(self):
        log = self.folder / "host.log"
        log.write_text("initial\n")
        appended = "界" * history.LOG_PAGE + "\nfinished\n"

        def finish(_):
            with log.open("a") as stream:
                stream.write(appended)
            atomic_json(self.folder / "state.json", {"status": "PASS"})

        with collection_lock(self.root), patch.object(history.time, "sleep", side_effect=finish) as delay:
            pages = list(history.follow(self.site, self.job))
            delay.assert_called_once()
        self.assertGreater(len(pages), 2)
        self.assertEqual("".join(page["text"] for page in pages), "initial\n" + appended)
        self.assertTrue(all(len(page["text"].encode()) <= history.LOG_PAGE for page in pages))

    def test_follow_waits_for_the_first_log_and_exits_if_the_coordinator_disappears(self):
        log = self.folder / "host.log"
        with patch.object(history.time, "sleep") as delay:
            with collection_lock(self.root):
                pages = history.follow(self.site, self.job)
                self.assertEqual(next(pages)["text"], "")
                log.write_text("token=private\n")
            self.assertEqual([page["text"] for page in pages], ["token=[redacted]\n"])
            delay.assert_called_once()

    def test_bounded_log_pages_and_path_checks(self):
        text = "abc" + "界" * history.LOG_PAGE
        (self.folder / "host.log").write_text(text)
        private_directory(self.folder / "logs")
        (self.folder / "logs/b04-build.txt").write_text("\x1b[1mhello\x1b[0m token=private")
        (self.folder / "logs/unsafe.txt").symlink_to(self.config)
        page = history.log_page(self.site, self.job)
        self.assertEqual(page["files"], ["host.log", "b04-build.txt"])
        self.assertEqual(
            history.log_page(self.site, self.job, "b04-build.txt")["text"], "hello token=[redacted]"
        )
        value = page["text"]
        while page["start"]:
            page = history.log_page(self.site, self.job, before=page["start"])
            value = page["text"] + value
        self.assertEqual(value, text)
        for job, filename in (
            ("../../site.toml", "host.log"),
            (self.job, "../plan.json"),
            (self.job, "unsafe.txt"),
            (self.job + "/..", "host.log"),
        ):
            with self.subTest(job=job, filename=filename), self.assertRaises(ValueError):
                history.log_page(self.site, job, filename)
        (self.folder / "host.log").unlink()
        (self.folder / "host.log").symlink_to(self.config)
        with self.assertRaises(OSError):
            history.log_page(self.site, self.job)
