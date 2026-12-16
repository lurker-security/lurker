import copy
import unittest

from lurker_lab.suites.schema import (case_key, digest, evidence_path, integer,
                                      round_plan, timestamp)


def key(identifier="B01", host="debian"):
    return "/".join([host, identifier] + ["none"] * 8 + ["default"])


def plan():
    return {"schema": 1, "round": "20261207T000000Z-example",
            "created": "2026-12-07T00:00:00Z", "deadline": "2026-12-14T00:00:00Z",
            "product_commit": "a" * 40, "product_tree": "b" * 40,
            "suite_commit": "c" * 40, "inventory_sha256": "d" * 64,
            "fixtures_sha256": "e" * 64, "hosts": ["debian"],
            "plan": [{"key": key(), "id": "B01", "host": "debian", "suite": "build",
                      "recipe_sha256": "f" * 64, "requires": [], "assertions": ["compile"]}]}


class PlanContractTests(unittest.TestCase):
    def test_round_trip_and_shared_dependency_graph(self):
        value = plan()
        for identifier in ("B02", "B03", "B04"):
            row = copy.deepcopy(value["plan"][0])
            row.update(key=key(identifier), id=identifier, requires=[key()])
            value["plan"].append(row)
        value["plan"][-1]["requires"].extend([key("B02"), key("B03")])
        self.assertIs(round_plan(value), value)

    def test_rejects_invalid_selection_before_dispatch(self):
        mutations = [
            lambda p: p.update(schema=True), lambda p: p.update(schema=2),
            lambda p: p.update(unknown="extra"), lambda p: p.update(plan=[]),
            lambda p: p.update(hosts=[]), lambda p: p.update(deadline=p["created"]),
            lambda p: p.update(product_commit="HEAD"),
            lambda p: p["plan"].append(copy.deepcopy(p["plan"][0])),
            lambda p: p["plan"][0].update(assertions=[]),
            lambda p: p["plan"][0].update(assertions=["compile", "compile"]),
            lambda p: p["plan"][0].update(host="ubuntu"),
            lambda p: p["plan"][0].update(requires=[key("B02")]),
            lambda p: p["plan"][0].update(requires=[key()]),
        ]
        for mutate in mutations:
            value = plan()
            mutate(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                round_plan(value)

    def test_cycle_after_a_shared_dependency(self):
        value = plan()
        row = copy.deepcopy(value["plan"][0])
        row.update(key=key("B02"), id="B02", requires=[key()])
        value["plan"].append(row)
        value["plan"][0]["requires"] = [key("B02")]
        with self.assertRaisesRegex(ValueError, "cyclic"):
            round_plan(value)

    def test_cross_host_dependencies_and_unsorted_keys(self):
        value = plan()
        row = copy.deepcopy(value["plan"][0])
        row.update(host="ubuntu", key=key(host="ubuntu"), requires=[key()])
        value["hosts"].append("ubuntu")
        value["plan"].append(row)
        with self.assertRaisesRegex(ValueError, "cross-host"):
            round_plan(value)
        row["requires"] = []
        value["plan"].reverse()
        with self.assertRaisesRegex(ValueError, "canonical order"):
            round_plan(value)

    def test_primitive_validation(self):
        for invalid in (True, -1, 1.0, "1"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                integer(invalid)
        for invalid in ("/etc/passwd", "../file", "cases/../file", "a//b", "./file", "a\\b", "a/", "a\x00b"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                evidence_path(invalid)
        for invalid in ("2026-02-30T00:00:00Z", "2026-12-07T00:00:00+00:00", "2026-12-07"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                timestamp(invalid)
        for invalid in ("A" * 64, "a" * 40, "z" * 64):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                digest(invalid)
        self.assertEqual(evidence_path("cases/file.json"), "cases/file.json")
        self.assertEqual(case_key(key())[1], "B01")


if __name__ == "__main__":
    unittest.main()
