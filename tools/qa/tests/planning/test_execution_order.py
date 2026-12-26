"""Check native ordering independently of canonical case key sorting."""

import unittest

from lurker_lab.suites.planning.execution_order import execution_order


class NativeExecutionOrderTests(unittest.TestCase):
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
        for first, later in (("S03", "V04"), ("V04", "R03")):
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

        registered = {host: supported_operations(host) for host in HOST_IDS}
        catalog, rows = qualification_candidates("1" * 64, registered)
        for host in HOST_IDS:
            with self.subTest(host=host):
                native = [row for row in rows if row["host"] == host]
                ordered = execution_order(native, catalog["recipes"])
                self.assertEqual(ordered, execution_order(reversed(native), catalog["recipes"]))
                self.assertCountEqual([row["key"] for row in ordered], [row["key"] for row in native])
                self.assertEqual(ordered[-1]["id"], "B06")
                seen = set()
                for row in ordered:
                    self.assertTrue(seen.issuperset(row["requires"]), row["key"])
                    seen.add(row["key"])
                ids = [row["id"] for row in ordered]
                self.assertLess(ids.index("B03"), ids.index("B04"))
                self.assertLess(ids.index("B04"), ids.index("B05"))
                self.assertLess(ids.index("B05"), ids.index("S03"))
                self.assertLess(ids.index("V09"), ids.index("E10"))
                if host == "dragonflybsd":
                    self.assertNotIn("R03", ids)
                else:
                    self.assertLess(ids.index("S03"), ids.index("R03"))
                    self.assertLess(ids.index("V08"), ids.index("R03"))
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
