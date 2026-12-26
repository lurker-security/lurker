"""Check that the DragonFly Go component recipe records the required test names."""

import importlib.util
import hashlib
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import Mock

SCRIPTS = Path(__file__).resolve().parents[3] / "qa"
SCRIPT = Path(__file__).resolve().parents[2] / "src/backends/dragonfly/build.py"
SPEC = importlib.util.spec_from_file_location("dragonfly_go_controls", SCRIPT)
controls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(controls)
FREEZE_SPEC = importlib.util.spec_from_file_location("dragonfly_go_freeze", SCRIPT.with_name("freeze.py"))
freeze = importlib.util.module_from_spec(FREEZE_SPEC)
FREEZE_SPEC.loader.exec_module(freeze)
RECOVERY_SPEC = importlib.util.spec_from_file_location("dragonfly_go_recovery", SCRIPTS / "cases/dragonfly/recovery.py")
recovery = importlib.util.module_from_spec(RECOVERY_SPEC)
RECOVERY_SPEC.loader.exec_module(recovery)


def event_log(*events):
    return [json.dumps({"Test": name, "Action": action}) for name, action in events]


class DragonFlyGoControls(unittest.TestCase):
    def test_registry_counts_sessions_separately_from_its_verified_operation_lock(self):
        registry = Path('/var/run/lurker-run/0/folders-1401')
        before = recovery.registry_entries(Mock(return_value=b'failed-session-old\n'), registry)
        native = Mock(side_effect=[b'failed-session-old\nlock\n', b'Regular File 0 600 1\n'])
        self.assertEqual(recovery.registry_entries(native, registry), before)
        self.assertEqual(native.call_args.args[0][-1], registry / 'lock')
        native = Mock(side_effect=[b'failed-session-old\nlock\nsession-new\n', b'Regular File 0 600 1\n'])
        self.assertEqual(recovery.registry_entries(native, registry), before | {'session-new'})
        native = Mock(side_effect=[b'lock\n', b'Symbolic Link 0 755 1\n'])
        with self.assertRaisesRegex(RuntimeError, 'operation lock differs'):
            recovery.registry_entries(native, registry)

    def test_named_controls_follow_the_native_source(self):
        source = (controls.NATIVE / "adapter_test.go").read_text()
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

    def test_native_go_accepts_stable_updates_on_target(self):
        version = controls.GO_MINIMUM
        self.assertTrue(controls.native_go(f"go version go{version} dragonfly/amd64"))
        self.assertTrue(controls.native_go(f"go version go{version}.1 dragonfly/amd64"))
        self.assertFalse(controls.native_go(f"go version go{version}rc1 dragonfly/amd64"))
        self.assertFalse(controls.native_go(f"go version go{version} linux/amd64"))

    def test_wire_header_prefers_installed_and_verifies_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            native = base / "include"
            installed = native / "vfs/fuse/fuse_abi.h"
            supplied = base / "base-source/sys/vfs/fuse/fuse_abi.h"
            header = b"required wire ABI fixture"
            pin = hashlib.sha256(header).hexdigest()
            supplied.parent.mkdir(parents=True)
            supplied.write_bytes(header)
            self.assertEqual(freeze.wire_header(base, pin, native), (supplied, False))
            installed.parent.mkdir(parents=True)
            installed.write_bytes(header)
            self.assertEqual(freeze.wire_header(base, pin, native), (installed, True))
            installed.write_bytes(b"updated native header")
            self.assertEqual(freeze.wire_header(base, pin, native), (installed, True))
            installed.unlink()
            supplied.write_bytes(b"changed fallback archive")
            with self.assertRaisesRegex(RuntimeError, "differs from the pinned input"):
                freeze.wire_header(base, pin, native)


if __name__ == "__main__":
    unittest.main()
