from copy import deepcopy
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.classification import CaseResult
from lurker_lab.suites.repeats import compare_repeats


class RepeatTests(unittest.TestCase):
    def setUp(self):
        step = dict(id="readback", expected=True, observed=True, status="PASS", exit=0, duration_ms=3)
        case = CaseResult("debian/S01", "PASS", "ok", observation={"steps": [step], "cleanup": "clean"})
        hosts = {key: dict(machine=key, package="original", cleanup="clean", cases={}) for key in HOST_IDS}
        hosts["debian"]["cases"][case.key] = case
        self.runs = [dict(round=name, revisions=[1], verdict="PASS", suite="same", fixtures="same",
                          hosts=deepcopy(hosts), recipes={case.key: "receipt"}) for name in ("one", "two", "three")]

    def test_timings_are_not_product_assertions(self):
        case = self.runs[2]["hosts"]["debian"]["cases"]["debian/S01"]
        case.observation["steps"][0]["duration_ms"] = 800
        self.assertEqual(compare_repeats(self.runs)["differences"], [])
        case.observation["steps"][0]["observed"] = 1
        result = compare_repeats(self.runs)
        self.assertEqual(result["differences"][0]["first_difference_from_initial"], [None, "readback"])

    def test_changed_inputs_and_repeated_ids(self):
        self.runs[1]["hosts"]["debian"]["machine"] = None
        self.runs[2]["hosts"]["macos"]["package"] = "other"
        self.assertEqual(compare_repeats(self.runs)["incomparable"],
                         [{"host": "debian", "inputs": ["machine"]}, {"host": "macos", "inputs": ["package"]}])
        self.runs[2]["round"] = "one"
        with self.assertRaisesRegex(ValueError, "distinct"):
            compare_repeats(self.runs)
