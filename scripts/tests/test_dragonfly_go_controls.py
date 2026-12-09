"""Check that the DragonFly Go component recipe records the required test names."""

import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "native/folder/gocryptfs/dragonfly/build.py"
SPEC = importlib.util.spec_from_file_location("dragonfly_go_controls", SCRIPT)
controls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(controls)


def event_log(*events):
    return [json.dumps({"Test": name, "Action": action}) for name, action in events]


class DragonFlyGoControls(unittest.TestCase):
    def test_named_controls_follow_the_native_source(self):
        source = SCRIPT.with_name("adapter_test.go").read_text()
        names = re.findall(r"^func (Test\w+)\(t \*testing\.T\)", source, re.MULTILINE)
        self.assertEqual(names, list(controls.ADAPTER_TESTS))
        log = event_log(*(event for name in reversed(names) for event in ((name, "run"), (name, "pass"))))
        self.assertEqual(controls.native_test_results(log),
                         [{"name": name, "outcome": "pass", "exit": 0} for name in names])

    def test_each_named_result_keeps_its_own_outcome(self):
        failed, skipped, missing = controls.ADAPTER_TESTS[:3]
        log = event_log((failed, "run"), (failed, "fail"), (skipped, "run"), (skipped, "skip"),
                       (missing, "run"))
        self.assertEqual(controls.native_test_results(log)[:3], [
            {"name": failed, "outcome": "fail", "exit": 1},
            {"name": skipped, "outcome": "skip", "exit": None},
            {"name": missing, "outcome": "missing", "exit": None},
        ])

    def test_names_and_completion_cannot_be_substituted(self):
        name = controls.ADAPTER_TESTS[0]
        for events in (
            [("TestUnexpected", "run")],
            [(name, "pass")],
            [(name, "run"), (name, "run")],
            [(name, "run"), (name, "pass"), (name, "pass")],
        ):
            with self.subTest(events=events), self.assertRaises(ValueError):
                controls.native_test_results(event_log(*events))

    def test_cached_root_mount_matches_native_control_for_either_filesystem(self):
        for filesystem in ("hammer2", "ufs"):
            rows = [f"vbd0s1d / {filesystem} rw 0 0", "devfs /dev devfs rw 0 0"]
            root = {"source": "vbd0s1d", "target": "/", "filesystem": filesystem, "readonly": False}
            self.assertEqual(controls.root_mount_evidence(rows, [root]), root)
            with self.assertRaisesRegex(RuntimeError, "differs"):
                controls.root_mount_evidence(rows, [root | {"readonly": True}])
            with self.assertRaisesRegex(RuntimeError, "one observed root"):
                controls.root_mount_evidence(rows, [root, root])


if __name__ == "__main__":
    unittest.main()
