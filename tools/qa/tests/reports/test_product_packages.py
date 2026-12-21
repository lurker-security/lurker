"""Prove the public report is closed, reproducible and independent of private records."""

from dataclasses import replace
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest

from lurker_lab.common.assets import asset_bytes
from lurker_lab.suites.classification import CaseResult, HostEvidence, unavailable
from lurker_lab.suites.reports.product_packages import host_package, consolidate, verify_links
from reports.test_evidence import sample


class ProductReportTests(unittest.TestCase):
    def setUp(self):
        recipe, self.bundle, case = sample()
        self.case = case
        operation = CaseResult(case.key.replace("/S09/", "/B06/"), "PASS", "ok")
        plan = [dict(host="debian", key=c.key, recipe_sha256=d * 64) for c, d in ((case, "a"), (operation, "b"))]
        presentation = dict(kind="pilot", limits=["Physical disk tests are disabled."], labels={"S09": "Forms", "B06": "Restore"},
                            matrix={"debian": {"luks": ["ext4"]}}, platforms={"debian": "Debian <control>"},
                            product_commit="1" * 40)
        self.frozen = dict(plan=dict(plan=plan, schema=3, hosts=["debian"], round="test", suite_commit="a" * 40,
                                     created="2026-01-01T00:00:00Z"), plan_sha256="c" * 64,
                           presentation=presentation, catalog=dict(recipes={"a" * 64: recipe, "b" * 64: dict(id="B06")}),
                           files={"report.html.j2": asset_bytes("_assets/product-report.html.j2")})
        self.host = HostEvidence("debian", dict(cleanup="clean"), (case, operation), "c" * 64)

    def transport(self, files):
        payload = {"report/" + k: v for k, v in files.items()}
        return SimpleNamespace(files=self.bundle.files | payload, json=self.bundle.json,
                               read=lambda k: payload[k] if k in payload else self.bundle.read(k))

    def test_closed_package_replays_with_matching_files_and_links(self):
        result, files = host_package(self.frozen, self.host, self.bundle)
        self.assertEqual(result["counts"]["planned"], 1)
        self.assertEqual(result["counts"]["FAIL"], 1)
        self.assertEqual(len(result["operations"]), 1)
        self.assertNotIn(b"<control>", files["index.html"])
        self.assertIn(b"&lt;control&gt;", files["index.html"])
        self.assertTrue(all(b"do-not-copy" not in v for v in files.values()))
        bundle = self.transport(files)
        items, summary, final = consolidate(self.frozen, [self.host], {"debian": bundle})
        self.assertEqual(items, [self.host])
        self.assertEqual(final, consolidate(self.frozen, items, {"debian": bundle})[2])
        self.assertEqual(result["counts"], summary["round"]["counts"])
        self.assertIn(b'hosts/debian/index.html#case-', final["index.html"])
        for name, data in files.items():
            self.assertEqual(data, final["hosts/debian/" + name])
        manifest = json.loads(final["manifest.json"])["files"]
        self.assertEqual({f["path"] for f in manifest}, set(final) - {"manifest.json"})
        for member in manifest:
            data = final[member["path"]]
            self.assertEqual((member["bytes"], member["sha256"]), (len(data), sha256(data).hexdigest()))

    def test_changed_extra_or_missing_report_cannot_contribute_passes_or_images(self):
        _, files = host_package(self.frozen, self.host, self.bundle)
        for bad in (files | {"index.html": b"false pass"}, files | {"session": b"private"}, {}):
            items, results, final = consolidate(self.frozen, [self.host], {"debian": self.transport(bad)})
            self.assertEqual(results["round"]["counts"]["ERROR"], 1)
            self.assertEqual(items[0].manifest_sha256, self.host.manifest_sha256)
            self.assertFalse(any(n.endswith(".png") for n in final))
            self.assertEqual(results["round"]["verdict"], "INCOMPLETE")

    def test_missing_host_has_a_status_and_no_fabricated_log(self):
        absent = unavailable(self.frozen["plan"], "debian")
        _, results, files = consolidate(self.frozen, [absent], {})
        self.assertEqual(results["round"]["cases"][0]["reason"], "SSH_UNREACHABLE")
        self.assertFalse(any("/logs/" in path for path in files))

    def test_operations_cannot_add_a_product_failure_or_hide_incomplete_cleanup(self):
        failure = replace(self.host.cases[1], status="FAIL", reason="cleanup")
        item = replace(self.host, cases=(CaseResult(self.case.key, "PASS", "ok"), failure))
        result, _ = host_package(self.frozen, item, self.bundle)
        self.assertEqual(result["counts"]["FAIL"], 0)
        self.assertEqual(result["verdict"], "INCOMPLETE")

    def test_broken_or_external_link_and_missing_anchor_are_rejected(self):
        for link in ("../private", "https://example.invalid", "#missing", "logs/missing.txt"):
            with self.subTest(link=link), self.assertRaises(ValueError):
                verify_links({"index.html": f'<a href="{link}">Open</a>'.encode()})
