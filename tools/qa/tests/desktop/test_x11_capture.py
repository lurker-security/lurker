"""Check the form capture boundary without a display."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.desktop.x11_capture import capture_window


class WindowCaptureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.authority = self.root / "Xauthority"
        self.authority.touch(mode=0o600)
        self.environment = {"DISPLAY": ":201", "XAUTHORITY": str(self.authority), "HOME": "unused"}
        self.tool = self.root / "probe"
        self.tool.write_bytes(b"inert")
        self.observer = {"path": str(self.tool), "sha256": sha256_file(self.tool)}
        self.window = {"found": True, "visible": True, "completed": True, "pid": 456,
                       "window": "0x400005", "width": 1160, "height": 820}
        self.run = self.enterContext(patch("lurker_lab.suites.desktop.x11_capture.subprocess.run"))

    def capture(self):
        return capture_window(self.observer, self.environment, self.window, self.root)

    def test_require_the_complete_live_form_before_launch(self):
        for key, value in (("pid", 1), ("window", "0x0"), ("window", "0x4;"), ("width", 1161),
                           ("height", 819), ("visible", False), ("found", 1), ("completed", False)):
            with self.subTest(key=key, value=value), patch.dict(self.window, {key: value}):
                with self.assertRaises(ValueError):
                    self.capture()
        self.run.assert_not_called()

    def test_reject_foreign_displays_and_a_changed_tool(self):
        for change in ({"DISPLAY": ":0"}, {"DISPLAY": "host:201"}, {"XAUTHORITY": "other"}):
            with patch.dict(self.environment, change), self.assertRaises(ValueError):
                self.capture()
        self.authority.chmod(0o644)
        with self.assertRaises(ValueError):
            self.capture()
        self.authority.chmod(0o600)
        self.tool.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.capture()
        self.run.assert_not_called()

    def test_discard_short_excess_and_failed_observer_output(self):
        length = 1160 * 820 * 3
        for status, size in ((0, length - 1), (0, length + 1), (1, length)):
            self.run.return_value = subprocess.CompletedProcess([], status, stdout=b"x" + bytes(size - 1))
            with self.assertRaises(ValueError):
                self.capture()
        self.run.side_effect = subprocess.TimeoutExpired([], 5, output=b"private")
        with self.assertRaises(ValueError) as error:
            self.capture()
        self.assertNotIn("private", str(error.exception))
        self.run.assert_called_with([str(self.tool), "capture-window", "456", "0x400005"], cwd=self.root,
                                    env={"DISPLAY": ":201", "XAUTHORITY": str(self.authority)},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=5)
