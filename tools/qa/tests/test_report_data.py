from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.bundles import publish_manifest
from lurker_lab.suites.classification import CaseResult, HostEvidence, qa_outcome
from lurker_lab.suites.reports.rendering import render_views, report_template
from lurker_lab.suites.reports.report_data import local_link, report_data
from test_receipts import observations
from test_schema import key


class ReportDataTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan, row, _, observation = observations()
        row["key"] = row["key"].removesuffix("default") + "long-fixture-key-" + "a" * 180
        observation["key"] = row["key"]
        self.bundle_root = self.root / "hosts/debian/bundle"
        (self.bundle_root / "logs").mkdir(parents=True)
        prefix = "<em>literal</em>\nUnicode \u65e5\u672c\u8a9e\n[redacted]\n".encode()
        self.log = prefix.ljust(4095, b"a") + "\u00e9\nfull log tail\n".encode()
        (self.bundle_root / "logs/compile.txt").write_bytes(self.log)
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
        self.assertEqual(step["bytes"], len(self.log))
        self.assertTrue(step["log_url"].startswith("../../hosts/debian/"))
        self.assertEqual((self.root / "reports/1" / step["log_url"]).resolve(), (self.bundle_root / "logs/compile.txt").resolve())
        views = render_views(report_template(), context)
        self.assertEqual(views, render_views(report_template(), context))
        self.assertIn(b"Cases executed on debian", views["index.html"])
        self.assertIn(b"1 / 1", views["index.html"])
        self.assertIn(b"Full log", views["detail.html"])
        self.assertIn(b"&lt;em&gt;literal&lt;/em&gt;", views["detail.html"])
        self.assertNotIn(b"<em>literal</em>", views["detail.html"])
        self.assertIn("Unicode \u65e5\u672c\u8a9e".encode(), views["detail.html"])
        self.assertIn(b"[redacted]", views["detail.html"])
        self.assertIn(self.plan["plan"][0]["key"].encode(), views["detail.html"])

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

    def test_empty_scope_and_blocked_case_without_a_log_render_status(self):
        original_plan = self.plan["plan"]
        self.plan["plan"] = []
        original_evidence = self.evidence[0]
        self.evidence[0] = replace(original_evidence, cases=())
        _, context = self.data()
        empty = render_views(report_template(), context)
        self.assertIn(b"No cases", empty["index.html"])
        self.assertNotIn(b"<progress", empty["index.html"])
        self.plan["plan"] = original_plan
        blocked = CaseResult(original_plan[0]["key"], "BLOCKED", "setup")
        self.evidence[0] = replace(original_evidence, cases=(blocked,))
        _, context = self.data()
        views = render_views(report_template(), context)
        self.assertIn(b"A required setup capability prevented execution.", views["detail.html"])
        self.assertNotIn(b"Full log", views["detail.html"])
        anchor = context["cases"][0]["anchor"].encode()
        self.assertIn(b"detail.html#" + anchor, views["index.html"])
        self.assertIn(b'id="' + anchor + b'"', views["detail.html"])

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

    def test_large_round_renders_every_detail_and_caps_summary_exceptions(self):
        hosts = sorted(HOST_IDS)
        outcomes = ["PASS"] * 3 + ["FAIL", "BLOCKED", "MISSING", "INVALID"] * 2
        reasons = {"PASS": "ok", "FAIL": "assertion", "BLOCKED": "setup",
                   "MISSING": "no-host", "INVALID": "integrity"}
        rows, evidence, inputs = [], [], []
        for host, outcome in zip(hosts, outcomes, strict=True):
            cases = []
            for index in range(101):
                case_key = key(host=host).removesuffix("default") + f"sample-{index:03}"
                rows.append(dict(self.plan["plan"][0], host=host, key=case_key))
                cases.append(CaseResult(case_key, outcome, reasons[outcome]))
            transfer = {"MISSING": "missing", "INVALID": "invalid"}.get(outcome, "verified")
            manifest = "2" * 64 if transfer == "verified" else None
            evidence.append(HostEvidence(host, None, tuple(cases), manifest))
            inputs.append(dict(host=host, transfer=transfer, manifest_sha256=manifest, reason=reasons[outcome]))
        plan = dict(self.plan, hosts=hosts, plan=rows)
        snapshot = dict(self.snapshot, inputs=inputs)
        presentation = dict(self.presentation, platforms={host: host for host in hosts},
                            matrix={host: ["outside the profile"] * 10 for host in hosts})
        results, context = report_data(plan, "1" * 64, snapshot, evidence, {}, presentation,
                                       self.root / "reports/1", self.root)
        self.assertEqual(results["counts"], {"planned": 1111, "PASS": 303, "FAIL": 202,
                                             "BLOCKED": 202, "MISSING": 202, "INVALID": 202})
        self.assertEqual((len(context["exceptions"]), context["omitted"]), (20, 788))
        views = render_views(report_template(), context)
        self.assertIn(b"788 additional exceptions", views["index.html"])
        self.assertEqual(views["detail.html"].count(b'<article id="case-'), 1111)
        self.assertTrue(all(case.key.encode() in views["detail.html"] for host in evidence for case in host.cases))

        migrated = [replace(item, cases=tuple(map(qa_outcome, item.cases))) for item in evidence]
        current, display = report_data(plan | {"schema": 3}, "1" * 64, snapshot, migrated, {}, presentation,
                                       self.root / "reports/1", self.root)
        self.assertEqual(current["counts"], {"planned": 1111, "PASS": 303, "FAIL": 202, "BLOCKED": 202,
                                             "ERROR": 404, "NOT RUN": 0, "RUNNING": 0, "NOT APPLICABLE": 0})
        self.assertEqual((len(display["exceptions"]), display["omitted"]), (20, 788))
        pages = render_views(report_template(), display)
        self.assertIn(b"788 additional exceptions", pages["index.html"])
        self.assertEqual(pages["detail.html"].count(b'<article id="case-'), 1111)
        self.assertEqual(pages, render_views(report_template(), display))


if __name__ == "__main__":
    unittest.main()
