import unittest

from lurker_lab.suites.planning.catalog import key_for
from lurker_lab.suites.reports.full_report_data import full_report_data
from lurker_lab.suites.reports.report_scope import report_labels


class FullReportDataTests(unittest.TestCase):
    def test_unpublished_plan_and_newer_missing_evidence_preserve_the_first_failure(self):
        key = key_for("debian", "B01")
        second = key_for("debian", "B02")
        untouched = key_for("debian", "B03")
        scope = dict.fromkeys([key, second, untouched], "Registered")
        failed = {"key": key, "status": "FAIL", "reason": "assertion", "first_step": "compile"}
        first = {"revision": 1, "cutoff": "2026-01-01T00:00:00Z", "cases": [failed]}
        run = {"round": "first", "kind": "pilot", "product_commit": "a" * 40, "keys": [key], "revisions": [first]}
        pending = dict(run, round="new", keys=[key, second], revisions=[])
        data = full_report_data(scope, report_labels(), [run, pending], {})
        self.assertEqual(data["kinds"], {"pilot": 2, "qualification": 0, "campaign": 0})
        self.assertEqual(data["totals"]["counts"]["FAIL"], 1)
        self.assertEqual(sum(row["observation"].startswith("Selected in a plan")
                             for host in data["hosts"] for row in host["rows"]), 1)
        self.assertEqual(data["totals"]["counts"]["NOT RUN"], 2)
        self.assertEqual(data["totals"]["executed"], 1)
        self.assertEqual(data["exceptions"][0]["observation"], "compile")
        missing = dict(failed, status="MISSING", reason="no-host", first_step=None)
        pending.update(keys=[key], revisions=[dict(first, cases=[missing])])
        data = full_report_data(scope, report_labels(), [run, pending], {})
        row = next(h for h in data["hosts"] if h["id"] == "debian")["rows"][0]
        self.assertEqual(row["status"], "ERROR")
        self.assertEqual(data["totals"]["counts"]["ERROR"], 1)
        self.assertEqual([r["status"] for r in row["history"]], ["MISSING", "FAIL"])
        self.assertEqual(data["totals"]["executed"], 0)

    def test_pilot_cannot_replace_failure_or_fill_an_unselected_case(self):
        key, other = (key_for("debian", name) for name in ("B05", "B06"))
        scope = dict.fromkeys((key, other), "Registered")
        failed = dict(key=key, status="FAIL", reason="assertion", first_step="install")
        passed = dict(failed, status="PASS", reason="ok", first_step=None)
        first = dict(revision=1, cutoff="2026-01-01T00:00:00Z", cases=[failed])
        run = dict(round="full", kind="qualification", product_commit=None, keys=[key], revisions=[first])
        pilot = dict(run, round="retry", kind="pilot", keys=list(scope),
                     revisions=[dict(first, cases=[passed, dict(passed, key=other)])])
        data = full_report_data(scope, report_labels(), [run, pilot], {})
        rows = {r["key"]: r for host in data["hosts"] for r in host["rows"]}
        self.assertEqual(rows[key]["status"], "FAIL")
        self.assertEqual(data["totals"]["total"], 1)
        self.assertNotIn(other, rows)
        excluded, = data["additional"]
        self.assertEqual((excluded["key"], excluded["category"], excluded["status"]),
                         (other, "EXCLUDED", "NOT RUN"))
        self.assertEqual(rows[key]["history"][0]["status"], "PASS")
        self.assertEqual(data["active"]["round"], "full")

    def test_unregistered_and_retired_cases_stay_outside_the_registered_counts(self):
        planned, old = "macos/R06", key_for("ubuntu", "B01")
        run = {"keys": [old], "round": "old", "kind": "qualification", "revisions": []}
        data = full_report_data({planned: "Planned"}, report_labels(), [run], {})
        self.assertEqual(data["totals"]["total"], 0)
        self.assertEqual(data["additional"][0]["key"], planned)
        self.assertEqual(data["historical"][0]["key"], old)
