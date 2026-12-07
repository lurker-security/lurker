from pathlib import Path
import tempfile
import unittest

from lurker_lab.environment.report_runtime import inputs, inventory, package_fingerprint


class PrivateReportRuntimeTests(unittest.TestCase):
    def test_runtime_and_bootstrap_inputs_have_fixed_artifact_identities(self):
        lock = inputs()
        self.assertEqual(lock["packages"]["Jinja2"]["version"], "3.1.6")
        self.assertEqual(lock["packages"]["MarkupSafe"]["version"], "3.0.4")
        for record in lock["packages"].values():
            self.assertEqual(len(record["sha256"]), 64)
            self.assertGreater(record["bytes"], 0)
            self.assertTrue(record["url"].startswith("https://files.pythonhosted.org/"))

    def test_runtime_inventory_rejects_bytecode_and_links_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "module.py").write_text("fixed source\n")
            self.assertIn("module.py", inventory(root))
            (root / "module.pyc").write_bytes(b"unverified bytecode")
            with self.assertRaisesRegex(ValueError, "bytecode"):
                inventory(root)
            (root / "module.pyc").unlink()
            (root / "alias.py").symlink_to("module.py")
            with self.assertRaisesRegex(ValueError, "link"):
                inventory(root)

    def test_installation_context_ignores_observation_history_but_binds_native_versions(self):
        first = {"manager": "pacman", "packages": {"gcc": "1"}, "observed_before": {"gcc": None}, "cohort": {"accepted": {"libc": "1"}}}
        repeat = first | {"observed_before": {"gcc": "1"}, "repository": {"observation": "changed metadata"}}
        self.assertEqual(package_fingerprint(first), package_fingerprint(repeat))
        changed = repeat | {"cohort": {"accepted": {"libc": "2"}}}
        self.assertNotEqual(package_fingerprint(first), package_fingerprint(changed))
