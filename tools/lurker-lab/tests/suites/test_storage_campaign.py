import unittest

from lurker_lab.suites.execution_order import execution_order
from lurker_lab.suites.storage_campaign import campaign_catalog


class StorageCampaignTests(unittest.TestCase):
    def test_one_package_cycle_per_independent_fault_campaign(self):
        for campaign, count in (("full-storage", 6), ("io-error", 3)):
            catalog, rows = campaign_catalog(["debian"], campaign)
            recipes = catalog["recipes"]
            ordered = execution_order(rows, recipes)
            self.assertEqual([ordered[0]["id"], ordered[-1]["id"]], ["B05", "B06"])
            self.assertEqual([recipes[row["recipe_sha256"]]["operation"] for row in ordered[1:-1]],
                             [campaign] * count)
            self.assertEqual(len(set(row["key"] for row in rows)), count + 2)

    def test_forbid_mixed_targets_and_unassigned_faults(self):
        for hosts, name in ((["debian", "gentoo"], "io-error"), (["macos"], "full-storage"),
                            (["debian"], "power-loss")):
            with self.assertRaises(ValueError):
                campaign_catalog(hosts, name)

    def test_staged_scripts_run_without_a_source_checkout(self):
        from pathlib import Path
        import subprocess
        import sys
        import tempfile
        from types import SimpleNamespace
        from lurker_lab.common.records import sha256_file
        from lurker_lab.common.source import package_tools
        from lurker_lab.suites.storage_campaign import stage_campaign
        from test_planner import tool_identity

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "tools.zip"
            package_tools(archive, tool_identity())
            inputs = SimpleNamespace(tools_archive=archive, tools_sha256=sha256_file(archive))
            for name in ("full-storage", "io-error"):
                work = root / name
                work.mkdir()
                script = stage_campaign(inputs, work, name)
                subprocess.run([sys.executable, "-I", "-S", "-B", str(script), "--help"],
                               check=True, cwd=work, stdout=subprocess.DEVNULL)
            inputs.tools_sha256 = "0" * 64
            with self.assertRaises(ValueError):
                stage_campaign(inputs, root, "full-storage")
