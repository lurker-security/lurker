from release_fixture import BUILD, release
from datetime import datetime, timedelta
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import read_json
from lurker_lab.suites.reports.baseline import freeze_baseline
from lurker_lab.suites.cli import main
from lurker_lab.suites.reports.publication import publish_snapshot, replay_snapshot
from test_planner import tool_identity


class PackageCommandTests(unittest.TestCase):
    def test_all_offline_hosts_still_publish_every_case_and_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release(root / "lab/packages")
            config = root / "site.toml"
            fixture = Path(__file__).resolve().parents[2] / "common/tests/fixtures/local-site.toml"
            config.write_text("".join(line for line in fixture.read_text().replace("./results", "./lab").splitlines(True)
                                      if not line.startswith(("source_root", "build_jobs"))))
            rules = root / "test-exclusions.toml"
            rules.write_text('[[exclusions]]\nhosts=["debian"]\ncases=["A02"]\nvariant="gnupg-add"\nreason="No add option."\n')
            from lurker_lab.common.transport.ssh import RemoteError
            with (patch("lurker_lab.suites.qa_planner.tools_identity", return_value=tool_identity()),
                  patch("lurker_lab.suites.coordinator.SSH", side_effect=RemoteError("offline")) as ssh,
                  patch("lurker_lab.common.transport.contact.poll", side_effect=TimeoutError("deadline")) as retries,
                  patch("lurker_lab.suites.packages.candidates.publish_candidates", side_effect=AssertionError("no builds")),
                  patch("subprocess.Popen", side_effect=AssertionError("unexpected process")),
                  redirect_stdout(StringIO())):
                self.assertEqual(main(["all", "--config", str(config), "--build", BUILD]), 2)
            self.assertEqual(ssh.call_count, len(HOST_IDS))
            self.assertEqual(retries.call_count, len(HOST_IDS))
            archive, = (root / "lab/test/rounds").iterdir()
            plan = read_json(archive / "round.json")
            self.assertEqual(read_json(archive / "inventory.json")["selection"], {"suites": ["cli"]})
            self.assertEqual({row["key"].split("/")[7] for row in plan["plan"]}, {"cli", "none"})
            self.assertEqual(datetime.fromisoformat(plan["deadline"]) - datetime.fromisoformat(plan["created"]), timedelta(hours=12))
            audit = read_json(archive / "reports/1/results.json")
            result = replay_snapshot(archive, 1)
            published = read_json(archive / "reports/1/report/results.json")
            self.assertEqual(published, {key: result[key] for key in published})
            self.assertEqual(len(audit["cases"]), len(plan["plan"]))
            self.assertEqual(len(result["operations"]), 2 * len(HOST_IDS))
            self.assertEqual({row["id"] for row in result["operations"]}, {"B05", "B06"})
            self.assertEqual({row["key"] for row in result["cases"] + result["operations"]},
                             {row["key"] for row in plan["plan"]})
            baseline = freeze_baseline(archive / "reports/1/snapshot.json")
            self.assertEqual(set(baseline["cases"]), {row["key"] for row in result["cases"]})
            self.assertEqual(len(result["hosts"]), 11)
            self.assertEqual(result["counts"]["PASS"], 0)
            self.assertEqual(result["counts"]["ERROR"], len(result["cases"]) - 1)
            self.assertEqual({case["reason"] for case in result["cases"]}, {"SSH_UNREACHABLE", "configured"})
            excluded, = [case for case in result["cases"] if case["status"] == "NOT APPLICABLE"]
            self.assertTrue(excluded["key"].endswith("/gnupg-add"))
            self.assertEqual(excluded["detail"], "No add option.")
            self.assertIsNone(excluded["log"])
            rules.unlink()
            self.assertTrue((archive / "reports/1" / result["report"]).is_file())

            from lurker_lab.suites.coordinator import collect_host
            from lurker_lab.suites.frozen import verify_archive
            from lurker_lab.suites.reports.report_archive import read_revision
            from lurker_lab.common.inventory import load_site

            host = load_site(config, package_qa=True).hosts["debian"]
            frozen = verify_archive(archive)
            detail = "Python 3.11 or later is unavailable on the assigned host"
            blocked = collect_host(archive, frozen, host, None, {"status": "blocked", "reason": detail})
            snapshot = read_json(archive / "reports/1/snapshot.json")
            inputs = [blocked if row["host"] == host.id else row for row in snapshot["inputs"]]
            updated = publish_snapshot(archive, inputs, snapshot["cutoff"])
            self.assertEqual(updated, replay_snapshot(archive, 2))
            self.assertEqual(result, replay_snapshot(archive, 1))
            indexed = read_revision(archive, frozen["plan"], frozen["plan_sha256"], 2)
            cases = [case for case in indexed["cases"] if case["key"].startswith("debian/")]
            self.assertTrue(cases)
            self.assertEqual({(case["status"], case["detail"]) for case in cases},
                             {("BLOCKED", detail), ("NOT APPLICABLE", "No add option.")})
            self.assertIn(detail, (archive / "reports/2/report/hosts/debian/index.html").read_text())
            from lurker_lab.suites.planning.repeats import read_repeat
            repeat = read_repeat(archive)
            self.assertEqual(repeat["revisions"], [1, 2])
            self.assertIsNone(repeat["hosts"]["debian"]["machine"])
            self.assertEqual(sum(len(entry["cases"]) for entry in repeat["hosts"].values()), len(plan["plan"]))

    def test_campaign_error_replays_outside_ordinary_results(self):
        from lurker_lab.common.transport.ssh import RemoteError
        from lurker_lab.suites.reports.full_report import full_report

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release(root / "lab/packages")
            config = root / "site.toml"
            example = Path(__file__).resolve().parents[2] / "conf/site.toml.example"
            config.write_text(example.read_text().replace("/srv/build/lurker/workspace", str(root / "lab")))
            with (patch("lurker_lab.suites.qa_planner.tools_identity", return_value=tool_identity()),
                  patch("lurker_lab.suites.coordinator.SSH", side_effect=RemoteError("offline")),
                  patch("lurker_lab.common.transport.contact.poll", side_effect=TimeoutError("deadline")),
                  patch("subprocess.Popen", side_effect=AssertionError("unexpected process")),
                  redirect_stdout(StringIO())):
                self.assertEqual(main(["campaign", "--config", str(config), "--build", BUILD,
                                       "--host", "debian", "--campaign", "io-error", "--disposable"]), 2)
            output = root / "lab/test"
            archive, = (output / "campaigns").iterdir()
            result = replay_snapshot(archive, 1)
            self.assertEqual(result["counts"]["ERROR"], 3)
            self.assertEqual(len(result["operations"]), 2)
            with redirect_stdout(StringIO()):
                self.assertEqual(main(["full-report", "--output-root", str(output)]), 0)
            page = (output / "full-report/index.html").read_bytes()
            self.assertEqual(page, full_report([output], private_logs=True))
            ordinary, extra = page.split(b'<section id="supplements">')
            self.assertNotIn(b"debian/C02/", ordinary)
            self.assertIn(b"debian/C02/cryfs", extra)
            self.assertIn(b"SSH_UNREACHABLE", extra)
