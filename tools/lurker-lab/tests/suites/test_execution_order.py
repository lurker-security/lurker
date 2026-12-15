"""Check native ordering independently of canonical case key sorting."""

import unittest

from lurker_lab.suites.planning.execution_order import execution_order, with_file_prerequisite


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

    def test_unpaired_device_is_not_executable_and_original_rows_stay_intact(self):
        device = {"id": "V01", "recipe_sha256": "product", "requires": [],
                  "key": "freebsd/V01/geli/ufs2/inner/device/mixed/cli/passphrase/aes/default"}
        file = device | {"key": device["key"].replace("/device/", "/file/")}
        recipes = {"product": {"phase": "exercise"}}
        with self.assertRaisesRegex(ValueError, "missing"):
            execution_order([device], recipes)
        resolved = with_file_prerequisite(device)
        self.assertEqual(resolved["requires"], [file["key"]])
        self.assertEqual(execution_order([device, file], recipes), [file, resolved])
        self.assertEqual(execution_order([resolved, file], recipes), [file, resolved])
        self.assertEqual(device["requires"], [])

    def test_mac_refusals_follow_positive_checks_even_if_their_keys_sort_first(self):
        for name in ("M02", "M04"):
            rows = [{"key": name + "/" + key, "id": name, "recipe_sha256": key, "requires": []}
                    for key in ("apple-refusal", "default")]
            recipes = {key: {"phase": "exercise", "parameters": {"negative": key == "apple-refusal"}}
                       for key in ("default", "apple-refusal")}
            self.assertEqual(execution_order(rows, recipes), rows[::-1])

    def test_phase_inversion_is_invalid(self):
        rows = [{"key": "build", "recipe_sha256": "build", "requires": ["cleanup"]},
                {"key": "cleanup", "recipe_sha256": "cleanup", "requires": []}]
        recipes = {"build": {"phase": "build"}, "cleanup": {"phase": "finalize"}}
        with self.assertRaisesRegex(ValueError, "later phase"):
            execution_order(rows, recipes)

    def test_later_product_dependencies_are_invalid_even_when_acyclic(self):
        for first, later in (("S03", "S07"), ("V04", "R03"), ("R03", "V10")):
            with self.subTest(first=first, later=later):
                rows = [{"key": first, "id": first, "recipe_sha256": "product", "requires": [later]},
                        {"key": later, "id": later, "recipe_sha256": "product", "requires": []}]
                with self.assertRaisesRegex(ValueError, "later phase"):
                    execution_order(rows, {"product": {"phase": "exercise"}})

    def test_duplicate_missing_and_cyclic_cases_are_rejected(self):
        first = {"key": "a", "recipe_sha256": "product", "requires": ["b"]}
        second = {"key": "b", "recipe_sha256": "product", "requires": ["a"]}
        for rows, reason in (([first, first], "duplicate"), ([first], "missing"), ([first, second], "cycle")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                execution_order(rows, {"product": {"phase": "exercise"}})

    def test_all_native_plans_follow_product_phases_in_both_input_orders(self):
        from lurker_lab.common.inventory import HOST_IDS
        from lurker_lab.suites.operations import supported_operations
        from lurker_lab.suites.planning.qualification_candidates import qualification_candidates
        from lurker_lab.suites.planning.reboot_policy import apply_reboot_assignments

        registered = {host: supported_operations(host) for host in HOST_IDS}
        catalog, rows = qualification_candidates("1" * 64, registered)
        for assigned in (set(), set(HOST_IDS) - {"macos"}):
            selected, plan = apply_reboot_assignments(catalog, rows, assigned)
            for host in HOST_IDS:
                with self.subTest(host=host, reboot=host in assigned):
                    native = [row for row in plan if row["host"] == host]
                    ordered = execution_order(native, selected["recipes"])
                    self.assertEqual(ordered, execution_order(reversed(native), selected["recipes"]))
                    self.assertCountEqual([row["key"] for row in ordered], [row["key"] for row in native])
                    self.assertEqual(ordered[-1]["id"], "B06")
                    seen = set()
                    for row in ordered:
                        self.assertTrue(seen.issuperset(row["requires"]), row["key"])
                        parts = row["key"].split("/")
                        if row["id"] in {"V01", "V02", "F02", "Y02"} and parts[5].startswith("device"):
                            paired = [key for key in row["requires"] if key.split("/")[:5] == parts[:5]]
                            self.assertEqual(len(paired), 1, row["key"])
                            self.assertEqual(paired[0].split("/")[5], parts[5].replace("device", "file"))
                        seen.add(row["key"])
                    ids = [row["id"] for row in ordered]
                    self.assertLess(ids.index("B03"), ids.index("B04"))
                    self.assertLess(ids.index("B04"), ids.index("B05"))
                    self.assertLess(ids.index("B05"), ids.index("S03"))
                    self.assertLess(ids.index("S03"), ids.index("R03"))
                    self.assertLess(ids.index("V09"), ids.index("E10"))
                    self.assertLess(ids.index("V08"), ids.index("R03"))
                    reboot = {"V10", "F06", "N06", "Y07"}
                    tail = [row["key"] for row in native if row["id"] in reboot]
                    self.assertEqual([row["key"] for row in ordered[-len(tail)-1:-1]], sorted(tail))
                    if host == "dragonflybsd":
                        position = {row["key"].split("/")[-1]: i for i, row in enumerate(ordered)
                                    if row["id"] == "Y06"}
                        self.assertLess(position["helper-lifecycle"], ids.index("E10"))
                        self.assertLess(ids.index("Y05"), position["monitor-loss"])
                    if host == "macos":
                        variants = [row["key"].split("/")[-1] for row in ordered if row["id"] == "M04"]
                        self.assertEqual(variants, ["same-parent", "cross-parent-refusal"])

    def test_historical_combined_selections_remain_schedulable(self):
        from lurker_lab.common.inventory import HOST_IDS
        from lurker_lab.suites.planning.development_catalog import DEVELOPMENT_SUITES, development_catalog
        from lurker_lab.suites.operations import supported_operations
        from lurker_lab.suites.planning.qualification_candidates import SELECTION_HOSTS

        registered = {host: supported_operations(host) for host in HOST_IDS}
        for suite in DEVELOPMENT_SUITES:
            hosts = sorted(SELECTION_HOSTS.get(suite, HOST_IDS))
            catalog, plan = development_catalog(hosts, "1" * 64, registered, suite=suite)
            for host in hosts:
                with self.subTest(suite=suite, host=host):
                    native = [row for row in plan if row["host"] == host]
                    ordered = execution_order(native, catalog["recipes"])
                    self.assertEqual(ordered, execution_order(reversed(native), catalog["recipes"]))
                    self.assertCountEqual([row["key"] for row in ordered], [row["key"] for row in native])
