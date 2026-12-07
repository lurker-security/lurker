from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.bundles import publish_manifest
from lurker_lab.suites.classification import CaseResult, HostEvidence
from lurker_lab.suites.rendering import render_views, report_template
from lurker_lab.suites.report_data import local_link, report_data
from test_receipts import observations
from test_schema import key


class ReportDataTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan, row, _, observation = observations()
        self.bundle_root = self.root / "hosts/debian/bundle"
        (self.bundle_root / "logs").mkdir(parents=True)
        data = b"a" * 4095 + "\u00e9<script>bad()</script>".encode()
        (self.bundle_root / "logs/compile.txt").write_bytes(data)
        self.bundle = publish_manifest(self.bundle_root, self.plan["round"], "debian", "1" * 64)
        inventory = {"cleanup": "clean", "retained": [], "os": "Linux", "release": "13.8", "arch": "x86_64",
                     "started": self.plan["created"], "ended": "2026-12-07T00:00:01.123Z", "packages": []}
        self.evidence = [HostEvidence("debian", inventory, (CaseResult(row["key"], "PASS", "ok", "2" * 64,
                                         observation=observation),), self.bundle.manifest_sha256)]
        self.snapshot = {"schema": 1, "round": self.plan["round"], "revision": 1, "plan_sha256": "1" * 64,
                         "cutoff": self.plan["deadline"], "inputs": [{"host": "debian", "transfer": "verified",
                         "reason": "ok", "manifest_sha256": self.bundle.manifest_sha256}]}
        self.presentation = {"schema": 1, "kind": "pilot", "platforms": {"debian": "Linux x86_64"},
                             "matrix": {"debian": ["outside the profile"] * 10}, "limits": ["Fixed profile limit."]}

    def data(self):
        return report_data(self.plan, "1" * 64, self.snapshot, self.evidence, {"debian": self.bundle},
                           self.presentation, self.root / "reports/1", self.root)

    def test_both_canonical_views_share_counts_and_have_safe_verified_links(self):
        results, context = self.data()
        self.assertEqual(results["counts"]["PASS"], 1)
        self.assertEqual(context["hosts"][0]["executed"], 1)
        self.assertEqual(context["hosts"][0]["elapsed"], "1123 ms")
        self.assertIn("development pilot", " ".join(context["limits"]).lower())
        step = context["cases"][0]["steps"][0]
        self.assertEqual(len(step["excerpt"].encode()), 4095)
        self.assertGreater(step["bytes"], 4096)
        self.assertTrue(step["log_url"].startswith("../../hosts/debian/"))
        views = render_views(report_template(), context)
        self.assertEqual(views, render_views(report_template(), context))
        self.assertIn(b"Cases executed on debian", views["index.html"])
        self.assertIn(b"1 / 1", views["index.html"])
        self.assertIn(b"Full log", views["detail.html"])
        self.assertNotIn(b"<script>", views["detail.html"])

    def test_exceptions_have_fixed_priority_and_a_twenty_row_limit(self):
        cases, rows = [], []
        statuses = ["MISSING", "BLOCKED", "INVALID", "FAIL"]
        reasons = {"MISSING": "no-receipt", "BLOCKED": "setup", "INVALID": "integrity", "FAIL": "assertion"}
        for index in range(1, 26):
            identifier = f"B{index:02}"
            status = statuses[index % 4]
            cases.append(CaseResult(key(identifier), status, reasons[status]))
            rows.append(dict(self.plan["plan"][0], key=key(identifier), id=identifier))
        self.plan["plan"] = rows
        self.evidence[0] = replace(self.evidence[0], cases=tuple(cases))
        results, context = self.data()
        self.assertEqual(len(context["exceptions"]), 20)
        self.assertEqual(context["omitted"], 5)
        self.assertEqual(context["exceptions"][0]["status"], "FAIL")
        self.assertEqual(results["counts"]["planned"], len(context["cases"]))

    def test_links_cannot_leave_archive_and_reserved_url_characters_are_quoted(self):
        name = "logs/digest#name?.txt"
        (self.bundle_root / name).write_text("fixed evidence")
        bundle = publish_manifest(self.bundle_root, self.plan["round"], "debian", "1" * 64)
        link = local_link(bundle, name, self.root / "reports/1", self.root)
        self.assertIn("digest%23name%3F.txt", link)
        with self.assertRaisesRegex(ValueError, "inside the round"):
            local_link(bundle, name, self.root / "reports/1", self.root / "elsewhere")
        with self.assertRaises(ValueError):
            local_link(bundle, "logs/missing", self.root / "reports/1", self.root)


if __name__ == "__main__":
    unittest.main()
