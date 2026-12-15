from pathlib import Path
import shutil
import unittest

import test_publication
from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.suites.classification import case_path
from lurker_lab.suites.reports.full_report import full_report, publish_full_report
from lurker_lab.suites.reports.publication import publish_snapshot
from lurker_lab.suites.reports.report_archive import read_rounds


class ReportArchiveTests(unittest.TestCase):
    def setUp(self):
        fixture = test_publication.PublicationTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.output = Path(fixture.temporary.name)
        self.root = self.output / "pilots" / fixture.plan["round"]
        self.root.parent.mkdir()
        fixture.root.rename(self.root)
        fixture.root = self.root
        self.fixture = fixture

    def test_unpublished_then_late_failure_and_duplicate_copies(self):
        self.assertEqual(read_rounds([self.output])[0]["revisions"], [])
        publish_snapshot(self.root, [self.fixture.missing], self.fixture.plan["deadline"])
        received = self.fixture.native_input(observed=1)
        publish_snapshot(self.root, [received], self.fixture.plan["deadline"])
        other = self.output / "replica"
        shutil.copytree(self.root, other / "rounds" / self.root.name)
        records = read_rounds([other, self.output])
        self.assertEqual(records, read_rounds([self.output], [self.root.name]))
        self.assertEqual([r["cases"][0]["status"] for r in records[0]["revisions"]], ["MISSING", "FAIL"])
        self.assertEqual(records[0]["revisions"][1]["cases"][0]["first_step"], "compile")
        publish_snapshot(self.root, [received], self.fixture.plan["deadline"])
        with self.assertRaisesRegex(ValueError, "conflicting copies"):
            read_rounds([other, self.output])

    def test_private_links_verify_bytes_and_stay_out_of_portable_exports(self):
        received = self.fixture.native_input()
        publish_snapshot(self.root, [received], self.fixture.plan["deadline"])
        page = publish_full_report([self.output])
        original = page.read_bytes()
        path = self.root / "hosts/debian" / received["manifest_sha256"] / "logs/compile.txt"
        link = ('href="../' + str(path.relative_to(self.output)) + '"').encode()
        self.assertIn(link, original)
        self.assertNotIn(b"native observation", original)
        self.assertNotIn(link, publish_full_report([self.output], self.output / "export").read_bytes())
        self.assertEqual(publish_full_report([self.output]).read_bytes(), original)
        path.write_bytes(b"corrupted")
        with self.assertRaisesRegex(ValueError, "case log differs"):
            publish_full_report([self.output])
        self.assertEqual(page.read_bytes(), original)

    def test_scope_comes_from_the_frozen_presentation(self):
        self.assertEqual(read_rounds([self.output])[0]["kind"], "pilot")
        path = self.root / "presentation.json"
        atomic_json(path, read_json(path) | {"kind": "qualification"})
        with self.assertRaisesRegex(ValueError, "presentation.json"):
            read_rounds([self.output])

    def test_blocked_case_displays_only_the_verified_capability_and_unavailable_checks(self):
        entry = self.fixture.native_input(blocked_probe={
            "capability": "native-case-capabilities",
            "unavailable": {"kernel.module.ufs": "blocked", "kernel.module.apfs": "blocked"},
            "observed": "private diagnostic text",
        })
        report = publish_snapshot(self.root, [entry], self.fixture.plan["deadline"])
        page = full_report([self.output])
        self.assertEqual(report["counts"]["BLOCKED"], 1)
        self.assertEqual(page.count(b"native-case-capabilities (kernel.module.apfs, kernel.module.ufs)"), 2)
        self.assertNotIn(b"private diagnostic text", page)
        bundle = self.root / "hosts/debian" / entry["manifest_sha256"]
        probe, = (bundle / "evidence").glob("*-blocked-probe.json")
        probe.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            full_report([self.output])
        probe.unlink()
        self.assertNotIn(b"native-case-capabilities", full_report([self.output]))

    def test_conflicting_publication_or_damaged_receipt_cannot_supply_a_result(self):
        entry = self.fixture.native_input()
        publish_snapshot(self.root, [entry], self.fixture.plan["deadline"])
        path = self.root / "reports/1/results.json"
        original = path.read_bytes()
        result = read_json(path)
        result["cases"][0]["status"] = "FAIL"
        atomic_json(path, result)
        with self.assertRaisesRegex(ValueError, "round results differ"):
            read_rounds([self.output])
        path.write_bytes(original)
        receipt = self.root / "hosts/debian" / entry["manifest_sha256"] / case_path(result["cases"][0]["key"])
        receipt.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            read_rounds([self.output])
        with self.assertRaisesRegex(ValueError, "unknown report round"):
            read_rounds([self.output], ["absent"])
