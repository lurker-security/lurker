"""Check native ordering independently of canonical case key sorting."""

import unittest

from lurker_lab.suites.execution_order import execution_order


class NativeExecutionOrderTests(unittest.TestCase):
    def test_file_precedes_device_and_install_precedes_both(self):
        rows = [
            {"key": "B05", "recipe_sha256": "install", "requires": []},
            {"key": "B06", "recipe_sha256": "restore", "requires": ["B05"]},
            {"key": "V01/device", "recipe_sha256": "storage", "requires": ["V01/file", "B05"]},
            {"key": "V01/file", "recipe_sha256": "storage", "requires": ["B05"]},
            {"key": "V02/file", "recipe_sha256": "storage", "requires": ["B05"]},
        ]
        recipes = {"install": {"phase": "install"}, "restore": {"phase": "finalize"}, "storage": {"phase": "exercise"}}
        expected = ["B05", "V01/file", "V01/device", "V02/file", "B06"]
        for order in (rows, list(reversed(rows))):
            self.assertEqual([row["key"] for row in execution_order(order, recipes)], expected)

    def test_phase_inversion_is_invalid(self):
        rows = [{"key": "build", "recipe_sha256": "build", "requires": ["cleanup"]},
                {"key": "cleanup", "recipe_sha256": "cleanup", "requires": []}]
        recipes = {"build": {"phase": "build"}, "cleanup": {"phase": "finalize"}}
        with self.assertRaisesRegex(ValueError, "later phase"):
            execution_order(rows, recipes)
