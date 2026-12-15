from collections import Counter
from pathlib import Path
import re
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.reports.report_scope import report_labels, report_scope


class FullReportScopeTests(unittest.TestCase):
    def test_inventory_matches_the_public_package_selection_and_ordered_checks(self):
        import subprocess
        import sys
        root = Path(__file__).resolve().parents[3]
        subprocess.run([sys.executable, "-B", "generate_inventory.py", "--check"], cwd=root, check=True)

    def test_every_published_catalog_variant_has_one_row_before_any_host_runs(self):
        inventory = Path(__file__).resolve().parents[5] / "DIRECTIVES/TEST_SUITES/TEST_CASES.html"
        variants = re.findall(r'data-status="(\w+)".*?<code class="key">([^<]+)</code>',
                              inventory.read_text(encoding="utf-8"))
        scope = report_scope()
        self.assertEqual(len(variants), len(scope))
        self.assertEqual({key: state for state, key in variants},
                         {key: label.lower().split()[0] for key, label in scope.items()})
        self.assertEqual({key.split("/")[0] for key in scope}, set(HOST_IDS))
        labels = report_labels()
        self.assertEqual({key.split("/")[1] for key in scope}, set(labels["procedures"]))
        self.assertEqual({key[0] for key in labels["procedures"]}, set(labels["families"]))
        self.assertEqual(Counter(scope.values()), {"Registered": 1960, "Optional": 2})
        self.assertEqual([k.rsplit("/", 1)[1] for k in scope if k.startswith("macos/S05/")],
                         ["macos-accessible-window"])
        self.assertFalse(any("negative-policy-blocked" in k for k in scope))
        self.assertEqual(set(labels["Coordinator controls"]), {f"T{i:02d}" for i in range(1, 20) if i != 4} | {"T04-preflight"})
        self.assertIn("prepared-host", labels["Saved package controls"])
        self.assertEqual(set(labels["Historical controls"]), {"T04", "stale-setup"})
        self.assertEqual(len(labels["Campaigns"]), 7)
        self.assertEqual(len(labels["Saved package controls"]), 8)
