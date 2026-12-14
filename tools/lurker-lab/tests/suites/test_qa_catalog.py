import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.catalog import qualification_catalog
from lurker_lab.suites.disruptive import is_disruptive
from lurker_lab.suites.qa_catalog import assigned_catalog, qa_catalog


class DisruptiveSelection(unittest.TestCase):
    def test_only_assigned_hosts_include_reboots(self):
        enabled = {"debian", "freebsd"}
        hosts = {name: dict(reboot_guest=name != "macos", allow_disruptive_tests=name in enabled)
                 for name in HOST_IDS}
        catalog, rows = assigned_catalog(hosts, {})
        reboots = [row for row in rows if row["id"] in {"V10", "F06", "N06", "Y07"}]
        self.assertEqual({row["host"] for row in reboots}, enabled)
        self.assertEqual(len(reboots), 13)
        self.assertEqual({row["host"] for row in rows if row["id"] == "V04"}, set(HOST_IDS))
        self.assertTrue(all(is_disruptive(catalog["recipes"][row["recipe_sha256"]]) for row in reboots))

    def test_future_stress_case_requires_opt_in(self):
        recipe = {"operation": "stress", "fixture": "none", "parameters": {"disruptive": True}}
        self.assertTrue(is_disruptive(recipe))

    def test_explicit_disabled_case_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "allow_disruptive_tests"):
            assigned_catalog({"debian": {"reboot_guest": True}}, {"cases": ["V10"]})



class PackageOnlyCatalog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = qualification_catalog(reboot_hosts=set())

    def setUp(self):
        self.enterContext(patch("lurker_lab.suites.qa_catalog.qualification_catalog", return_value=self.original))

    def test_full_inventory_keeps_exercise_and_lifecycle(self):
        catalog, rows = qa_catalog(reboot_hosts=set())
        by_key = {row["key"]: row for row in rows}
        expected = {row["key"]: row for row in self.original[1]
                    if row["id"] not in ("B01", "B02", "B03", "B04", "R05", "Y03")}
        self.assertEqual(list(by_key), sorted(expected))
        self.assertEqual(len(by_key), 1905)
        for identifier in ("B05", "B06"):
            self.assertEqual({row["host"] for row in rows if row["id"] == identifier}, set(HOST_IDS))
        for row in rows:
            original = expected[row["key"]]
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(recipe["requires"], row["requires"])
            self.assertNotIn("lockfile_sha256", recipe["parameters"])
            self.assertNotIn(recipe["artifact_kind"], {"staged", "source", "test"})
            if row["id"] == "B05":
                self.assertEqual(row["requires"], [])
                self.assertEqual(row["assertions"], ["initial-installation-restorable", "candidate-install-exit",
                                                      "installed-bytes-match", "installed-admin-owned"])
            else:
                self.assertEqual(row["assertions"], original["assertions"])
                self.assertTrue(set(original["requires"]).issubset(row["requires"]))

    def test_filtered_pilots_always_finalize_installs(self):
        from lurker_lab.suites.execution_order import execution_order

        for selection in (["S01", "E01"], ["B05"], ["B06"]):
            catalog, rows = qa_catalog(reboot_hosts=set(), cases=selection)
            for host in HOST_IDS:
                ordered = execution_order([row for row in rows if row["host"] == host], catalog["recipes"])
                self.assertEqual([row["id"] for row in ordered], ["B05", *sorted(set(selection) - {"B05", "B06"}), "B06"])

    def test_device_selection_keeps_file_dependency(self):
        for host in ("openbsd", "netbsd"):
            key = next(row["key"] for row in self.original[1]
                       if row["host"] == host and row["id"] == "V01" and "/device/" in row["key"])
            _, rows = qa_catalog(hosts=[host], cases=[key, key], reboot_hosts=set())
            paired = key.replace("/device/", "/file/")
            selected = {row["key"]: row for row in rows}
            self.assertIn(paired, selected[key]["requires"])
            self.assertIn(paired, selected)
            self.assertIn("B05", {row["id"] for row in rows})
            self.assertEqual(len(rows), len(selected))

    def test_source_checks_are_never_selectable(self):
        for identifier in ("B01", "B02", "B03", "B04", "R05", "Y03"):
            with self.assertRaisesRegex(ValueError, "unavailable QA"):
                qa_catalog(reboot_hosts=set(), cases=[identifier])

    def test_named_package_pilots_preserve_exercises_and_filter_build_steps(self):
        for selection in (["smoke"], ["file", "storage"], ["policy"], ["frontend"], ["implemented"]):
            with self.subTest(selection=selection):
                catalog, rows = qa_catalog(hosts=["debian"], suites=selection, reboot_hosts=set())
                self.assertEqual({row["host"] for row in rows}, {"debian"})
                self.assertEqual(len({row["key"] for row in rows}), len(rows))
                self.assertTrue({"B05", "B06", "E01", "S01"} <= {row["id"] for row in rows})
                self.assertTrue(all(recipe["phase"] not in {"source", "build"}
                                    for recipe in catalog["recipes"].values()))
        with self.assertRaisesRegex(ValueError, "unavailable QA"):
            qa_catalog(hosts=["debian"], suites=["file"], cases=["B04"], reboot_hosts=set())
