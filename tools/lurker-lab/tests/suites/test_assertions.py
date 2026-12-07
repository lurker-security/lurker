import unittest

from lurker_lab.suites.assertions import canonical, compare, evaluate


class ComparisonTests(unittest.TestCase):
    def test_all_six_comparisons(self):
        cases = [("exact", {"exit": 0, "payload": [True, None]}, {"payload": [True, None], "exit": 0}),
                 ("bytes", [0, 255, 1], [0, 255, 1]),
                 ("digest", "a" * 64, "a" * 64),
                 ("set", ["b", {"name": "a"}], [{"name": "a"}, "b"]),
                 ("integer-range", {"min": 2, "max": 5}, 5),
                 ("integer-range", {"min": -15, "max": -1}, -9),
                 ("absence", None, None)]
        for rule, expected, observed in cases:
            with self.subTest(rule=rule):
                self.assertTrue(compare(rule, expected, observed))

    def test_negative_comparisons_and_exact_types(self):
        for rule, expected, observed in [("exact", True, 1), ("exact", 1, 1.0),
                                         ("bytes", [0, 1], [1, 0]),
                                         ("digest", "a" * 64, "b" * 64),
                                         ("set", ["a"], ["b"]),
                                         ("integer-range", {"min": 2, "max": 5}, 6),
                                         ("absence", None, False)]:
            with self.subTest(rule=rule):
                self.assertFalse(compare(rule, expected, observed))

    def test_malformed_values_are_integrity_errors(self):
        for rule, expected, observed in [("shell", 0, 0), ("bytes", [256], []),
                                         ("bytes", [0], [True]), ("digest", "a" * 64, "bad"),
                                         ("set", [1, 1], [1]), ("set", [1], [1, 1]),
                                         ("integer-range", {"min": 5, "max": 2}, 3),
                                         ("integer-range", {"min": 0, "max": 2}, True),
                                         ("absence", False, None)]:
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                compare(rule, expected, observed)
        for value in (float("nan"), float("inf"), {1: "a"}, (1, 2), b"bytes", "\ud800"):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                canonical(value)

    def test_candidate_cannot_replace_the_recipe_expectation(self):
        recipe = {"id": "exit", "comparison": "exact", "expected": 0}
        step = {"id": "exit", "expected": 0, "observed": 1, "status": "FAIL"}
        self.assertEqual(evaluate(recipe, step), "FAIL")
        step["status"] = "PASS"
        with self.assertRaisesRegex(ValueError, "contradicts"):
            evaluate(recipe, step)
        step["expected"] = 1
        with self.assertRaisesRegex(ValueError, "frozen recipe"):
            evaluate(recipe, step)


if __name__ == "__main__":
    unittest.main()
