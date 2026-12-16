import copy
import hashlib
from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.bundles import publish_manifest
from lurker_lab.suites.classification import (case_path, classify_host, counts,
                                              unavailable, verdict, verified_in_place)
from test_receipts import observations
from test_schema import key


class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan, self.row, self.assertions, self.value = observations()
        self.recipes = {self.row["recipe_sha256"]: {"assertions": self.assertions, "artifact_kind": "none"}}
        self.host = {"schema": 1, "round": self.plan["round"], "host": "debian", "plan_sha256": "1" * 64,
                     "os": "Linux", "release": "13.8", "arch": "x86_64", "kernel": "6.12",
                     "boot_ids": ["boot-id"], "login_uid": 1300, "started": self.plan["created"],
                     "ended": self.plan["created"], "profile_sha256": "2" * 64, "setup_sha256": "3" * 64,
                     "product_commit": self.plan["product_commit"], "suite_commit": self.plan["suite_commit"],
                     "tools": [], "packages": [], "cleanup": "clean", "retained": []}
        atomic_json(self.root / "host.json", self.host)
        (self.root / "logs").mkdir()
        (self.root / "logs/compile.txt").write_text("fixed native log")

    def collect(self):
        bundle = publish_manifest(self.root, self.plan["round"], "debian", "1" * 64)
        return classify_host(self.plan, "1" * 64, "debian", bundle, self.recipes, self.plan["deadline"])

    def write(self, value=None):
        value = value or self.value
        atomic_json(self.root / case_path(value["key"]), value)

    def test_independent_packages_use_only_declared_or_embedded_revisions(self):
        from lurker_lab.suites.classification import package_revision
        from types import SimpleNamespace
        key = "debian/B05/test"
        path = "evidence/" + hashlib.sha256(key.encode()).hexdigest() + "-package-inventory.json"
        rows = [dict(key=key, host="debian", id="B05")]
        assignment = dict(path="debian/pkg.deb", sha256="b" * 64, bytes=42, product_commit=None)
        inspected = dict(assignment, host="debian", embedded_commit=None)
        bundle = SimpleNamespace(files={path: {}}, json=lambda _: inspected)
        self.assertIsNone(package_revision(bundle, assignment, "debian", rows))
        inspected.update(embedded_commit="c" * 40, product_commit="c" * 40)
        self.assertEqual(package_revision(bundle, assignment, "debian", rows), "c" * 40)
        assignment["product_commit"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "differs"):
            package_revision(bundle, assignment, "debian", rows)
        inspected.update(embedded_commit=None, product_commit="d" * 40)
        self.assertEqual(package_revision(bundle, assignment, "debian", rows), "d" * 40)

    def test_package_receipt_and_inventory_cannot_substitute_another_package(self):
        self.plan.update(schema=3, product_commit=None)
        self.host.update(profile_sha256=None, product_commit=None)
        assigned = dict(name="assigned-package", kind="package", bytes=42, sha256="b" * 64)
        self.host["packages"] = [assigned]
        atomic_json(self.root / "host.json", self.host)
        self.value["artifact_sha256"] = assigned["sha256"]
        self.recipes[self.row["recipe_sha256"]]["artifact_kind"] = "package"
        self.write()
        bundle = publish_manifest(self.root, self.plan["round"], "debian", "1" * 64)

        def observe(record):
            return classify_host(self.plan, "1" * 64, "debian", bundle, self.recipes,
                                 self.plan["deadline"], assignment=record).cases[0]

        self.assertEqual(observe(assigned).status, "PASS")
        for record in (dict(assigned, sha256="c" * 64), dict(assigned, bytes=43), {"problem": "absent"}):
            case = observe(record)
            self.assertEqual((case.status, case.reason), ("ERROR", "RESULT_INTEGRITY_ERROR"))

    def test_in_place_proof_requires_verified_bytes_and_no_installer_attempt(self):
        case = "debian/B05/fixture"
        sha = "b" * 64
        prefix = "evidence/" + hashlib.sha256(case.encode()).hexdigest()
        probe = {"capability": "isolated-installation", "mode": "verified-in-place", "sha256": sha}
        files = {"admin_owned": True, "bytes_match": True}
        evidence = {prefix + "-blocked-probe.json": probe, prefix + "-existing-installation.json": files,
                    prefix + "-package-inventory.json": {"sha256": sha, "files": {"bin": {}}, "bytes": 10}}
        receipt = {"key": case, "status": "BLOCKED", "reason": "setup", "artifact_sha256": sha, "steps": [],
                   "cleanup": "not-needed", "evidence": list(evidence)}
        inventory = [{"kind": "installed", "name": "verified-in-place", "sha256": sha, "bytes": 10}]
        self.assertTrue(verified_in_place(receipt, inventory, evidence.__getitem__))
        for change in ({"steps": [{}]}, {"status": "FAIL"}, {"artifact_sha256": "c" * 64}, {"cleanup": "unknown"}):
            self.assertFalse(verified_in_place(receipt | change, inventory, evidence.__getitem__))
        files["admin_owned"] = False
        self.assertFalse(verified_in_place(receipt, inventory, evidence.__getitem__))

    def test_status_counts_and_failure_priority(self):
        self.write()
        result = self.collect()
        self.assertEqual(verdict(result.cases), "PASS")
        self.assertEqual(counts(result.cases), {"planned": 1, "PASS": 1, "FAIL": 0, "BLOCKED": 0, "MISSING": 0, "INVALID": 0})
        self.value.update(status="FAIL", reason="assertion")
        self.value["steps"][0].update(observed={"exit": 1}, status="FAIL", exit=1)
        self.write()
        result = self.collect()
        missing = unavailable(self.plan, "debian").cases
        self.assertEqual(verdict(result.cases + missing), "FAIL")
        self.assertEqual(result.cases[0].public()["first_step"], "compile")
        self.assertEqual(verdict(missing), "INCOMPLETE")
        self.assertEqual(verdict(()), "INCOMPLETE")

    def test_missing_receipt_and_unknown_host_cleanup(self):
        self.assertEqual(self.collect().cases[0].reason, "no-receipt")
        self.write()
        self.host.update(cleanup="unknown")
        atomic_json(self.root / "host.json", self.host)
        result = self.collect()
        self.assertEqual(verdict(result.cases, unresolved=result.inventory["cleanup"] == "unknown"), "INCOMPLETE")

    def test_receipt_error_is_local_but_unplanned_case_invalidates_host(self):
        second = copy.deepcopy(self.row)
        second.update(key=key("B02"), id="B02")
        self.plan["plan"].append(second)
        self.write()
        atomic_json(self.root / case_path(second["key"]), {"schema": 1})
        result = self.collect()
        self.assertEqual([case.status for case in result.cases], ["PASS", "INVALID"])
        atomic_json(self.root / case_path(key("B03")), {"key": key("B03")})
        result = self.collect()
        self.assertEqual([case.status for case in result.cases], ["INVALID", "INVALID"])

    def test_claimed_unplanned_key_and_changed_host_identity(self):
        self.write()
        wrong = dict(self.value, key=key("B02"))
        atomic_json(self.root / case_path(self.value["key"]), wrong)
        self.assertEqual(self.collect().cases[0].status, "INVALID")
        self.write()
        self.host["suite_commit"] = "0" * 40
        atomic_json(self.root / "host.json", self.host)
        self.assertEqual(self.collect().cases[0].status, "INVALID")

    def test_wrong_artifact_and_absent_log_are_invalid(self):
        self.recipes[self.row["recipe_sha256"]]["artifact_kind"] = "installed"
        self.value["artifact_sha256"] = "4" * 64
        self.write()
        self.assertEqual(self.collect().cases[0].status, "INVALID")
        self.host["packages"] = [{"name": "/usr/bin/lurker", "kind": "installed", "sha256": "4" * 64, "bytes": 123}]
        atomic_json(self.root / "host.json", self.host)
        self.assertEqual(self.collect().cases[0].status, "PASS")
        self.value["steps"][0]["log"] = "logs/absent.txt"
        self.write()
        self.assertEqual(self.collect().cases[0].status, "INVALID")

    def test_dependency_claim_is_verified_from_classified_results(self):
        second = copy.deepcopy(self.row)
        second.update(key=key("B02"), id="B02", requires=[self.row["key"]])
        self.plan["plan"].append(second)
        blocked = dict(self.value, key=second["key"], status="BLOCKED", reason="dependency", steps=[], started=None)
        self.write(blocked)
        self.assertEqual([case.status for case in self.collect().cases], ["MISSING", "BLOCKED"])
        self.write()
        self.assertEqual([case.status for case in self.collect().cases], ["PASS", "INVALID"])
        executed = dict(self.value, key=second["key"])
        self.write(executed)
        self.assertEqual([case.status for case in self.collect().cases], ["PASS", "PASS"])
        (self.root / case_path(self.row["key"])).unlink()
        self.assertEqual([case.status for case in self.collect().cases], ["MISSING", "INVALID"])

    def test_cleanup_and_late_evidence_do_not_become_a_pass(self):
        self.value["cleanup"] = "retained"
        self.write()
        result = self.collect()
        self.assertEqual((result.cases[0].status, result.cases[0].reason), ("FAIL", "cleanup"))
        self.value.update(cleanup="clean", ended="2026-12-15T00:00:00Z")
        self.write()
        self.assertEqual(self.collect().cases[0].status, "MISSING")

    def test_dependency_validation_uses_final_predecessor_status(self):
        middle = dict(self.row, key=key("B03"), id="B03", requires=[self.row["key"]])
        blocked = dict(self.row, key=key("B02"), id="B02", requires=[middle["key"]])
        self.plan["plan"].extend([blocked, middle])
        self.write(dict(self.value, key=middle["key"]))
        self.write(dict(self.value, key=blocked["key"], status="BLOCKED", reason="dependency", steps=[], started=None))
        self.assertEqual([case.status for case in self.collect().cases], ["MISSING", "BLOCKED", "INVALID"])

    def test_non_utf8_log_invalidates_only_its_receipt(self):
        self.write()
        (self.root / "logs/compile.txt").write_bytes(b"\xff\xfe")
        self.assertEqual(self.collect().cases[0].status, "INVALID")


if __name__ == "__main__":
    unittest.main()


class PackageOutcomeTests(unittest.TestCase):
    def test_automation_errors_preserve_product_failures(self):
        from lurker_lab.suites.classification import CaseResult, qa_outcome

        failure = CaseResult("product", "FAIL", "assertion")
        for status, reason, expected in (("MISSING", "no-receipt", "RESULT_ABSENT"),
                                         ("INVALID", "integrity", "RESULT_INTEGRITY_ERROR"),
                                         ("FAIL", "script-error", "script-error")):
            error = qa_outcome(CaseResult("automation", status, reason))
            self.assertEqual((error.status, error.reason), ("ERROR", expected))
            self.assertEqual(verdict([error]), "INCOMPLETE")
            self.assertEqual(verdict([error, qa_outcome(failure)]), "FAIL")
