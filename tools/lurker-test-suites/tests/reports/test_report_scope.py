from html.parser import HTMLParser
import json
from pathlib import Path
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.reports.report_scope import report_labels, report_scope


class InventoryPage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.statuses = {}
        self.section = self.route = self.capture = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "section":
            self.section = attrs["id"]
        elif tag == "article":
            self.route = (attrs["data-group"], int(attrs["data-check"]))
            self.status = attrs["data-status"]
            self.notice = ""
        elif tag == "p" and self.route and self.status == "excluded":
            self.capture = "notice"
        elif tag == "code":
            self.capture = "key"
        elif tag == "script" and attrs.get("id") == "checks":
            self.capture = "checks"

    def handle_data(self, data):
        if self.capture == "key":
            self.rows.append((data, self.section, *self.route))
            self.statuses[data] = (self.status, self.notice)
        elif self.capture == "notice":
            self.notice += data
        elif self.capture == "checks":
            self.checks = json.loads(data)

    def handle_endtag(self, tag):
        if tag == "article":
            self.route = None
        if tag in {"code", "script", "p"}:
            self.capture = None


class FullReportScopeTests(unittest.TestCase):
    def test_inventory_matches_the_public_package_selection_and_ordered_checks(self):
        import subprocess
        import sys
        root = Path(__file__).resolve().parents[2]
        subprocess.run([sys.executable, "-B", "lurker_test.py", "inventory", "--check"], cwd=root, check=True)

    def test_each_key_has_its_own_host_group_and_ordered_results(self):
        from collections import Counter
        from lurker_lab.suites.planning.groups import case_group
        from lurker_lab.suites.reports.report_scope import product_catalog

        page = InventoryPage()
        page.feed((Path(__file__).resolve().parents[4] / "docs/qa/TEST_CASES.html").read_text(encoding="utf-8"))
        catalog = product_catalog()
        counts = Counter(key.split("/", 1)[1] for key in catalog)
        self.assertCountEqual([row[0] for row in page.rows], list(catalog))
        for key, section, group, index in page.rows:
            count = counts[key.split("/", 1)[1]]
            self.assertEqual(section, "common" if count == len(HOST_IDS) else "unique" if count == 1 else "shared")
            self.assertEqual(group, case_group(key))
            expected = [[s["id"], s["comparison"], s["expected"]] for s in catalog[key]["assertions"]]
            self.assertEqual(page.checks[index], expected, key)

    def test_inventory_and_csv_match_the_planned_cases_and_exclusions(self):
        from tempfile import TemporaryDirectory
        from lurker_lab.suites.planning.exclusions import read_exclusions
        from lurker_lab.suites.planning.inventory import selection_csv
        from lurker_lab.suites.planning.qa_catalog import qa_catalog
        from lurker_lab.suites.planning.selection_csv import read_selection

        root = Path(__file__).resolve().parents[4]
        project = root / "tools/lurker-test-suites"
        rules = project / "conf/test-exclusions.toml"
        catalog, rows = qa_catalog(exclusions=read_exclusions(rules))
        page = InventoryPage()
        page.feed((root / "docs/qa/TEST_CASES.html").read_text(encoding="utf-8"))
        planned = {}
        for row in rows:
            recipe = catalog["recipes"][row["recipe_sha256"]]
            if recipe["phase"] == "exercise":
                reason = recipe["parameters"].get("not_applicable")
                planned[row["key"]] = ("excluded", "NOT APPLICABLE · " + reason) if reason else ("eligible", "")
        self.assertEqual(page.statuses, planned)
        with TemporaryDirectory() as directory:
            site = Path(directory) / "site.toml"
            site.write_bytes((project / "tests/fixtures/local-site.toml").read_bytes())
            site.with_name(rules.name).write_bytes(rules.read_bytes())
            output = site.with_name("test-selection.csv")
            output.write_text(selection_csv(site))
            selected = read_selection(output)
        self.assertCountEqual(selected, [k for k, (status, _) in planned.items() if status == "eligible"])

    def test_reports_use_only_installed_product_cases(self):
        from lurker_lab.suites.planning.groups import GROUPS, OPERATIONS, case_group
        from lurker_lab.suites.planning.product_scope import require_product_scope
        from lurker_lab.suites.reports.report_scope import product_catalog

        catalog = product_catalog()
        scope = report_scope()
        self.assertEqual(set(catalog), set(scope))
        self.assertEqual(set(scope.values()), {"Registered"})
        self.assertEqual({key.split("/")[0] for key in scope}, set(HOST_IDS))
        self.assertEqual({case_group(key) for key in scope}, set(GROUPS))
        for recipe in catalog.values():
            require_product_scope(recipe)
            self.assertNotIn(recipe["id"], OPERATIONS)
        labels = report_labels()
        self.assertEqual({key.split("/")[1] for key in scope}, set(labels["procedures"]) - OPERATIONS)
        self.assertTrue({"A01", "A02", "S03"} <= set(labels["procedures"]))
        self.assertFalse({"B01", "F03", "Y03"} & set(labels["procedures"]))
        self.assertEqual(set(labels["Coordinator controls"]), {f"T{i:02d}" for i in range(1, 20) if i != 4} | {"T04-preflight"})
        self.assertIn("prepared-host", labels["Saved package controls"])
        self.assertEqual(set(labels["Historical controls"]), {"T04", "stale-setup"})
        self.assertEqual(len(labels["Saved package controls"]), 8)
