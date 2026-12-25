"""Prove the public report is closed, reproducible and independent of private records."""

from contextlib import redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from lurker_lab.common.assets import asset_bytes
from lurker_lab.suites.classification import CaseResult, HostEvidence, unavailable
from lurker_lab.suites.cli import main
from lurker_lab.suites.reports.product_packages import host_package, consolidate, manifest, verify_links
from lurker_lab.suites.reports.verify_package import verify_package
from reports.test_evidence import sample


class ProductReportTests(unittest.TestCase):
    def setUp(self):
        recipe, self.bundle, case = sample()
        self.case = case
        operation = CaseResult(case.key.replace("/S09/", "/B06/"), "PASS", "ok")
        plan = [dict(host="debian", key=c.key, recipe_sha256=d * 64) for c, d in ((case, "a"), (operation, "b"))]
        presentation = dict(schema=3, kind="pilot", limits=["Physical disk tests are disabled."], labels={"S09": "Forms", "B06": "Restore"},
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

    def save(self, files):
        root = Path(self.enterContext(TemporaryDirectory())) / "report"
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return root

    def test_copied_reports_verify_without_a_site_or_archive(self):
        _, files = host_package(self.frozen, self.host, self.bundle)
        _, _, full = consolidate(self.frozen, [self.host], {"debian": self.transport(files)})
        for scope, payload in (("debian", files), ("round", full)):
            with self.subTest(scope=scope), redirect_stdout(StringIO()) as output:
                self.assertEqual(main(["verify-report", str(self.save(payload))]), 0)
                result = json.loads(output.getvalue())
                self.assertEqual((result["scope"], result["verified_files"]), (scope, len(payload)))
                self.assertEqual(result["verdict"], "FAIL")

    def test_frozen_presentation_controls_new_storage_diagnostics(self):
        stem = sha256(self.case.key.encode()).hexdigest()
        self.case.observation["evidence"].append(f"evidence/{stem}-first-mount-error.json")
        self.bundle.json = lambda _: {"problem": "[Errno 6] Device not configured: 'private'"}
        case = replace(self.case, first_step="first-mount-identified")
        host = replace(self.host, cases=(case, self.host.cases[-1]))
        for version, message in ((2, None), (3, "The mount check returned Device not configured (errno 6).")):
            with self.subTest(version=version):
                self.frozen["presentation"]["schema"] = version
                result, local = host_package(self.frozen, host, self.bundle)
                self.assertEqual(result["cases"][0]["diagnosis"], message)
                self.assertEqual(result["cases"][0]["status"], "FAIL")
                accepted, _, _ = consolidate(self.frozen, [host], {"debian": self.transport(local)})
                self.assertEqual(accepted, [host])

    def test_preserve_reports_that_predate_the_exclusion_column(self):
        template = self.frozen["files"]["report.html.j2"]
        self.frozen["files"]["report.html.j2"] = template.replace(b"NOT APPLICABLE", b"PASS")
        result, local = host_package(self.frozen, self.host, self.bundle)
        self.assertNotIn("NOT APPLICABLE", result["counts"])
        accepted, _, full = consolidate(self.frozen, [self.host], {"debian": self.transport(local)})
        self.assertEqual(accepted, [self.host])
        self.assertEqual(full["hosts/debian/results.json"], local["results.json"])
        self.assertEqual(verify_package(self.save(full))["counts"]["ERROR"], 0)

    def test_configured_exclusion_has_a_reason_but_does_not_change_the_pass_rate(self):
        from lurker_lab.suites.interfaces.cli_actions import cli_action_recipes

        recipe = next(r for r in cli_action_recipes("debian") if r["key"].endswith("/gnupg-add"))
        reason = "Installed GnuPG lacks --add-recipients."
        record = dict(status="NOT APPLICABLE", started=None, ended=self.frozen["plan"]["created"], artifact_sha256=None,
                      recipe_sha256="d" * 64, duration_ms=0, steps=[], evidence=[], cleanup="not-needed")
        skip = CaseResult(recipe["key"], "NOT APPLICABLE", "configured", "a" * 64,
                          observation=record, detail=reason)
        self.frozen["plan"]["plan"].append(dict(host="debian", key=skip.key, recipe_sha256="d" * 64))
        self.frozen["catalog"]["recipes"]["d" * 64] = recipe
        self.frozen["presentation"]["labels"]["A02"] = "Actions"
        passed = CaseResult(self.case.key, "PASS", "ok")
        host = replace(self.host, cases=(passed, skip, self.host.cases[-1]))
        _, local = host_package(self.frozen, host, self.bundle)
        _, _, full = consolidate(self.frozen, [host], {"debian": self.transport(local)})
        for files in (local, full):
            result = verify_package(self.save(files))
            self.assertEqual(result["verdict"], "PASS")
            self.assertEqual(result["counts"]["NOT APPLICABLE"], 1)
            self.assertIn(b"100.0% (1 of 1)", files["index.html"])
            self.assertIn(reason.encode(), files["index.html"])
            log = next(data for name, data in files.items() if name.endswith(".txt"))
            self.assertIn(reason.encode(), log)

    def test_changed_missing_extra_and_linked_files_fail_verification(self):
        _, files = host_package(self.frozen, self.host, self.bundle)
        root = self.save(files)
        path = root / next(k for k in files if k.startswith("logs/"))
        path.write_bytes(b"edited")
        with self.assertRaisesRegex(ValueError, "manifest"):
            verify_package(root)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "manifest"):
            verify_package(root)
        path.symlink_to(root / "index.html")
        with self.assertRaisesRegex(ValueError, "link"):
            verify_package(root)
        extra = files | {"cache.txt": b"temporary"}
        extra["manifest.json"] = manifest(extra)
        with self.assertRaisesRegex(ValueError, "unrelated"):
            verify_package(self.save(extra))

    def test_evidence_has_to_match_the_case_after_copy(self):
        report, files = host_package(self.frozen, self.host, self.bundle)
        row = report["cases"][0]
        for key, contents in (("data", json.dumps(json.loads(files[row["data"]]) | {"status": "PASS"}).encode()),
                              ("log", b"another case")):
            with self.subTest(key=key):
                changed = files | {row[key]: contents}
                changed["manifest.json"] = manifest(changed)
                with self.assertRaisesRegex(ValueError, "case"):
                    verify_package(self.save(changed))

    def test_a_new_top_manifest_cannot_hide_an_invalid_host_or_bad_summary(self):
        _, files = host_package(self.frozen, self.host, self.bundle)
        _, _, full = consolidate(self.frozen, [self.host], {"debian": self.transport(files)})
        changed = full | {"hosts/debian/index.html": b"edited"}
        changed["manifest.json"] = manifest(changed)
        with self.assertRaisesRegex(ValueError, "manifest|link"):
            verify_package(self.save(changed))
        result = json.loads(full["results.json"])
        result["cases"][0]["title"] = "Changed"
        full["results.json"] = json.dumps(result).encode()
        full["manifest.json"] = manifest(full)
        with self.assertRaisesRegex(ValueError, "consolidated"):
            verify_package(self.save(full))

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
