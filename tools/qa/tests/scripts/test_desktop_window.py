"""Pure evidence/ownership checks; no display server or encryption executes."""
import importlib.util
from pathlib import Path
import json
import tempfile
from lurker_lab.common.scratch import scratch_root
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("window_probe", Path(__file__).parents[2] / "cases/test-desktop-window.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class WindowEvidence(unittest.TestCase):
    def setUp(self):
        self.results = Path(self.enterContext(tempfile.TemporaryDirectory(dir=scratch_root())))
        self.enterContext(mock.patch.object(probe, "result_root", return_value=self.results))
        self.app = mock.Mock(pid=2231)
        self.app.poll.return_value = None
        self.window = {"pid": 2231, "window": "0x200001", "visible": True, "found": True,
                       "completed": True, "width": 1340, "height": 860}

    def observe(self, action, change=None):
        output = json.dumps(self.window | (change or {})).encode()
        with mock.patch.object(probe.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=output)) as run:
            result = probe.observe({"path": "/probe"}, {}, self.app, action, self.window)
        self.assertEqual(run.call_args.args[0], ["/probe", action, "2231"])
        return result

    def test_live_window_requires_same_reply_and_normal_close(self):
        for action in ("identity", "ping", "close"):
            self.assertEqual(self.observe(action), self.window)

    def test_wrong_identity_dead_child_or_missing_reply_fails(self):
        for change in ({"pid": 2232}, {"width": 12}, {"height": 900}, {"window": "0x21"},
                       {"visible": False}, {"completed": False}):
            with self.assertRaises(RuntimeError):
                self.observe("ping", change)
        self.app.poll.return_value = 0
        with self.assertRaises(RuntimeError):
            self.observe("close")

    def test_private_server_loader_path_cannot_leak_into_the_application(self):
        with tempfile.TemporaryDirectory(prefix="lurker-server-libs-", dir=scratch_root()) as libraries:
            with mock.patch.dict(probe.os.environ, {"LD_LIBRARY_PATH": "/untrusted", "LD_PRELOAD": "/untrusted.so", "WAYLAND_DISPLAY": "existing"}, clear=True):
                app, server = probe.display_environments(":87", "/private/auth", [Path(libraries)])
            self.assertFalse(any(name.startswith("LD_") for name in app))
            self.assertNotIn("WAYLAND_DISPLAY", app)
            self.assertEqual(str(Path(libraries).resolve()), server["LD_LIBRARY_PATH"])
            self.assertNotIn("LD_PRELOAD", server)

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory(prefix="lurker-window-unit-", dir=self.results) as root:
            output = probe.private_output(Path(root) / "new")
            self.assertEqual(0o700, output.stat().st_mode & 0o777)
            with self.assertRaises(FileExistsError):
                probe.private_output(output)

    def test_output_outside_results_directory_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "results directory"):
            probe.private_output(Path.home() / "not-a-lurker-test-output")


if __name__ == "__main__":
    unittest.main()
