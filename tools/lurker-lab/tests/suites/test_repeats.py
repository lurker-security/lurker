from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import json
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.classification import CaseResult
from lurker_lab.suites.cli import main
from lurker_lab.suites.repeats import compare_repeats, read_repeat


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

    def test_compare_cli_offline_and_verdict_precedence(self):
        with (patch("lurker_lab.suites.repeats.read_repeat", side_effect=lambda path: self.runs[int(path.name)]),
              patch("subprocess.Popen", side_effect=AssertionError("offline comparison started a process")),
              redirect_stderr(StringIO()), redirect_stdout(StringIO()) as output):
            self.assertEqual(main(["compare", "0", "1", "2"]), 0)
            self.assertEqual(json.loads(output.getvalue())["differences"], [])
            self.runs[2]["hosts"]["debian"]["cleanup"] = "retained"
            self.assertEqual(main(["compare", "0", "1", "2"]), 2)
            self.runs[0]["verdict"] = "FAIL"
            self.assertEqual(main(["compare", "0", "1", "2"]), 1)
            self.assertEqual(main(["compare", "0", "0", "2"]), 64)

    def test_cannot_substitute_all_host_pilot(self):
        frozen = {"plan": {"round": "example", "schema": 3, "hosts": sorted(HOST_IDS)},
                  "presentation": {"kind": "pilot"}}
        with patch("lurker_lab.suites.repeats.verify_archive", return_value=frozen):
            with self.assertRaisesRegex(ValueError, "complete package rounds"):
                read_repeat(Path("example"))
