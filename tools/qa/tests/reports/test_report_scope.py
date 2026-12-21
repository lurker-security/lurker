from pathlib import Path
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.reports.report_scope import report_labels, report_scope


class FullReportScopeTests(unittest.TestCase):
    def test_inventory_matches_the_public_package_selection_and_ordered_checks(self):
        import subprocess
        import sys
        root = Path(__file__).resolve().parents[2]
        subprocess.run([sys.executable, "-B", "generate_inventory.py", "--check"], cwd=root, check=True)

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
        self.assertTrue({"A01", "A02", "S09"} <= set(labels["procedures"]))
        self.assertFalse({"B01", "F03", "Y03"} & set(labels["procedures"]))
        self.assertEqual(set(labels["Coordinator controls"]), {f"T{i:02d}" for i in range(1, 20) if i != 4} | {"T04-preflight"})
        self.assertIn("prepared-host", labels["Saved package controls"])
        self.assertEqual(set(labels["Historical controls"]), {"T04", "stale-setup"})
        from lurker_lab.suites.campaigns.campaign_catalog import CAMPAIGNS
        self.assertEqual(set(labels["Campaigns"]), set(CAMPAIGNS))
        self.assertEqual(len(labels["Saved package controls"]), 8)
