"""Select only unexecuted host and case pairs from the same test cycle."""

from hashlib import sha256
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.planning.selection_csv import read_selection


generator = run_path(str(Path(__file__).resolve().parents[2] / "generate_inventory.py"))
verify = "lurker_lab.suites.reports.verify_package.verified_report"


def key(host):
    return host + "/A01/none/none/none/none/login-user/cli/none/none/close"


def report(kind, outcomes, checksum="a", **overrides):
    rows = [dict(key=key(host), status=status) for host, status in outcomes.items()]
    operations = [dict(host="ubuntu", id="B05", data="installation.json")]
    result = dict(scope="round", kind=kind, suite_commit="1" * 40, product_commit="2" * 40,
                  cases=rows, operations=operations)
    return result | overrides, {"installation.json": json_bytes(dict(artifact_sha256=checksum * 64))}


class RemainingSelection(unittest.TestCase):
    def setUp(self):
        self.first = report("qualification", dict(archlinux="PASS", debian="FAIL", macos="ERROR",
                                                  ubuntu="BLOCKED", fedora="NOT RUN", netbsd="NOT APPLICABLE"))

    def test_keep_the_exact_host_and_case_across_partial_pilots(self):
        second = report("pilot", dict(fedora="FAIL"))
        third = report("pilot", dict(ubuntu="BLOCKED"))
        with patch(verify, side_effect=[self.first, second, third]), TemporaryDirectory() as temp:
            output = Path(temp) / "remaining.csv"
            output.write_text(generator["selection_csv"](remaining_from=["one", "two", "three"]))
            self.assertEqual(read_selection(output), [key("ubuntu")])
        with patch(verify, side_effect=[self.first, second, report("pilot", dict(ubuntu="ERROR"))]):
            self.assertEqual(generator["remaining_keys"](["one", "two", "three"]), set())

    def test_retry_unverified_dispatch_and_kernel_changes_only(self):
        first = report("qualification", dict(ubuntu="ERROR", fedora="ERROR", macos="ERROR", debian="ERROR"))
        for row, reason in zip(first[0]["cases"], ("DISPATCH_ERROR", "KERNEL_CHANGED", "script-error", "DISPATCH_ERROR")):
            row["reason"] = reason
        first[0]["cases"][-1]["receipt_sha256"] = "b" * 64
        with patch(verify, return_value=first):
            self.assertEqual(generator["remaining_keys"](["one"]), {key("ubuntu"), key("fedora")})
        with patch(verify, side_effect=[first, report("pilot", dict(ubuntu="PASS", fedora="FAIL"))]):
            self.assertEqual(generator["remaining_keys"](["one", "two"]), set())

    def test_runner_fix_requires_the_same_recipe_and_package(self):
        recipe = {"action": "close"}
        stamp = sha256(json_bytes(recipe)).hexdigest()
        first = report("qualification", dict(ubuntu="BLOCKED"))
        later = report("pilot", dict(ubuntu="FAIL"), suite_commit="3"*40)
        for result, files in (first, later):
            result["cases"][0]["data"] = "case.json"
            files["case.json"] = json_bytes(dict(recipe_sha256=stamp))
        with patch(verify, side_effect=[first, later]):
            self.assertEqual(generator["remaining_keys"](["one", "two"]), set())
        with patch(verify, return_value=first), self.assertRaisesRegex(ValueError, "current recipe"):
            generator["remaining_keys"](["one"], {key("ubuntu"): {"action": "different"}})
        for field, value in (("case.json", dict(recipe_sha256="c"*64)),
                             ("installation.json", dict(artifact_sha256=None)),
                             ("installation.json", dict(artifact_sha256="b"*64))):
            changed = (later[0], later[1] | {field: json_bytes(value)})
            with patch(verify, side_effect=[first, changed]), self.assertRaisesRegex(ValueError, "does not prove"):
                generator["remaining_keys"](["one", "two"])

    def test_refuse_wrong_report_or_a_repeat_of_an_executed_case(self):
        for bad in (report("pilot", dict(debian="PASS")), report("pilot", dict(ubuntu="RUNNING")),
                    report("qualification", dict(ubuntu="PASS")), report("pilot", dict(ubuntu="FAIL"), checksum="b"),
                    report("pilot", dict(ubuntu="PASS"), suite_commit="3" * 40),
                    report("pilot", dict(ubuntu="PASS"), product_commit="4" * 40),
                    report("pilot", dict(ubuntu="PASS"), scope="ubuntu")):
            with patch(verify, side_effect=[self.first, bad]), self.assertRaises(ValueError):
                generator["remaining_keys"](["one", "two"])

    def test_do_not_generate_a_selection_from_an_unverified_report(self):
        with patch(verify, side_effect=ValueError("bad manifest")), self.assertRaisesRegex(ValueError, "bad manifest"):
            generator["remaining_keys"](["bad"])

    def test_failed_only_still_skips_blocked_and_error_cases(self):
        with patch(verify, return_value=self.first), TemporaryDirectory() as temp:
            output = Path(temp) / "failed.csv"
            output.write_text(generator["selection_csv"](failed_from="one"))
            self.assertEqual(read_selection(output), [key("debian")])
