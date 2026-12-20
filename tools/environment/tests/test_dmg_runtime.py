from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.runtime_inputs import inputs, inventory
from lurker_lab.environment.dmg_runtime import inspect


class PackagingRuntimeTests(unittest.TestCase):
    def test_dmg_runtime_has_the_exact_declared_pure_python_packaging_inputs(self):
        lock = inputs("macos-dmg")
        self.assertEqual(set(lock["packages"]), {"ds-store", "mac-alias"})
        self.assertTrue(all(record["version"] for record in lock["packages"].values()))
        self.assertTrue(all(record["filename"].endswith("-py3-none-any.whl") for record in lock["packages"].values()))
        with self.assertRaisesRegex(ValueError, "unknown private Python runtime"):
            inputs("unplanned-runtime")

    def test_missing_dmg_runtime_is_reported_without_creating_a_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            row = inspect("/usr/bin/python", temporary, {})
            self.assertEqual(row["status"], "blocked")
            self.assertEqual(list(Path(temporary).iterdir()), [])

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
