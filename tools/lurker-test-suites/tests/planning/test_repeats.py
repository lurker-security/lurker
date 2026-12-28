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
from lurker_lab.suites.planning.repeats import command_audit, compare_repeats, read_repeat, runtime_inputs


class RepeatTests(unittest.TestCase):
    def setUp(self):
        step = dict(id="readback", expected=True, observed=True, status="PASS", exit=0, duration_ms=3)
        case = CaseResult("debian/S01", "PASS", "ok", observation={"steps": [step], "cleanup": "clean"})
        hosts = {key: dict(machine=key, package="original", cleanup="clean", cases={}, command_audit=command_audit([]),
                           runtime={"platform": "same", "tools": "same", "settings": "same"}) for key in HOST_IDS}
        hosts["debian"]["cases"][case.key] = case
        self.runs = [dict(round=name, revisions=[1], verdict="PASS", suite="same", fixtures="same",
                          hosts=deepcopy(hosts), recipes={case.key: "receipt"}) for name in ("one", "two", "three")]

    def test_compare_settings_and_tools_without_round_specific_paths(self):
        host = {"kernel": "OpenBSD 8", "tools": [{"name": "python", "version": "3", "sha256": "a" * 64,
                                                 "path": "/run/one/bin/python"}]}
        probe = {"identity": dict(system="OpenBSD", arch="amd64", distribution="", distribution_release="",
                                  uid=501, boot="first"), "tool_ready": {"python": True},
                 "capabilities": [dict(id="setting.openbsd.memory-maps", status="ready",
                                       expected={"allowkmem": "1"}, observed={"allowkmem": "1"})]}
        site = {"ssh": "alias-one"}
        initial = runtime_inputs(host, probe, site)
        for run in self.runs:
            run["hosts"]["openbsd"]["runtime"] = initial
        host["tools"][0]["path"] = "/run/two/bin/python"
        probe["identity"]["boot"] = "second"
        site["ssh"] = "new-alias"
        self.assertEqual(runtime_inputs(host, probe, site), initial)
        host["tools"][0]["sha256"] = "b" * 64
        probe["capabilities"][0]["observed"]["allowkmem"] = "0"
        self.runs[2]["hosts"]["openbsd"]["runtime"] = runtime_inputs(host, probe, site)
        self.assertEqual(compare_repeats(self.runs)["incomparable"],
                         [{"host": "openbsd", "inputs": ["tools", "settings"]}])

    def test_checkout_commands_have_the_same_scope_as_installed_commands(self):
        commands = [["tools/lurker-env/lurker_env.py", "apply"],
                    ["python3", "-B", "tools/lurker-build/lurker_build.py", "all"],
                    ["python3", "-m", "lurker_build.engine.cli", "all"],
                    ["python3", "tools/lurker-test-suites/lurker_test.py", "--help"]]
        case = CaseResult("debian/B05", "FAIL", "assertion", observation={"steps": [
            {"id": str(index), "argv": argv} for index, argv in enumerate(commands)]})
        self.assertEqual([item["tool"] for item in command_audit([case])["out_of_scope"]],
                         ["lurker_env.py", "lurker_build.py", "python3"])

    def test_command_audit_separates_package_inspection_from_builds(self):
        commands = [["/usr/bin/dpkg-deb", "--info", "file"], ["cc", "test.c"], ["pkg", "add", "file"],
                    ["sudo", "-n", "--", "/usr/bin/dpkg-deb", "--build", "file"], ["cargo", "test"]]
        case = CaseResult("debian/B05", "FAIL", "assertion", observation={"steps": [
            {"id": str(index), "argv": argv} for index, argv in enumerate(commands)]})
        audit = command_audit([case, CaseResult("debian/S01", "ERROR", "lost")])
        self.assertEqual((audit["assertion_commands"], audit["absent_receipts"]), (5, 1))
        self.assertEqual([item["tool"] for item in audit["out_of_scope"]], ["dpkg-deb", "cargo"])
        self.runs[1]["hosts"]["debian"]["command_audit"] = audit
        self.assertEqual(compare_repeats(self.runs)["incomparable"], [{"host": "debian", "inputs": ["command_audit"]}])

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
        with (patch("lurker_lab.suites.planning.repeats.read_repeat", side_effect=lambda path: self.runs[int(path.name)]),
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
        with patch("lurker_lab.suites.planning.repeats.verify_archive", return_value=frozen):
            with self.assertRaisesRegex(ValueError, "complete package rounds"):
                read_repeat(Path("example"))
