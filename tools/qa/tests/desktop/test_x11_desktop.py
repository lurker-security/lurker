import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.suites.desktop.x11_desktop import application_environment, run_desktop


class DesktopPrerequisiteTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.request = {"schema": 1, "root": str(self.root / "display"), "binary": "/installed/lurker-desktop",
                        "binary_sha256": "1" * 64, "uid": os.getuid(), "observer": {}, "tools": {},
                        "environment": {"PATH": "/usr/bin:/bin"}, "timeout_seconds": 60}

    def test_scripted_desktop_cache_is_private_and_separate_from_monitored_home(self):
        base = {"HOME": str(self.root / "home")}
        app = application_environment(self.root, base)
        cache = Path(app["XDG_CACHE_HOME"])
        self.assertEqual(cache, self.root / "cache")
        self.assertEqual(cache.stat().st_mode & 0o777, 0o700)
        self.assertNotIn("XDG_CACHE_HOME", base)
        with self.assertRaises(FileExistsError):
            application_environment(self.root, base)

    def test_missing_display_tools_block_before_any_process_launch(self):
        with patch("lurker_lab.suites.desktop.x11_desktop.platform.system", return_value="Linux"), \
             patch("lurker_lab.suites.desktop.x11_desktop.subprocess.Popen", side_effect=AssertionError("must not launch")):
            result = run_desktop(self.request)
        self.assertEqual((result["status"], result["cleanup"], result["processes"]), ("blocked", "clean", []))
        self.assertEqual(result["missing"], ["Xvfb", "xauth"])
        self.assertEqual(result, read_json(self.root / "display/result.json"))

    def test_changed_or_unavailable_observer_blocks_before_application_launch(self):
        record = {"path": "/unavailable/test-tool", "sha256": "1" * 64}
        self.request.update(observer=record, tools=dict.fromkeys(("Xvfb", "xauth"), record))
        with patch("lurker_lab.suites.desktop.x11_desktop.platform.system", return_value="Linux"), \
             patch("lurker_lab.suites.desktop.x11_desktop.subprocess.Popen", side_effect=AssertionError("must not launch")):
            result = run_desktop(self.request)
        self.assertEqual((result["status"], result["reason"], result["processes"]), ("blocked", "desktop-tool-changed", []))

    def test_missing_input_tool_blocks_a_workflow_before_application_launch(self):
        record = {"path": "/unavailable/test-tool", "sha256": "1" * 64}
        self.request["tools"] = dict.fromkeys(("Xvfb", "xauth"), record)
        with patch("lurker_lab.suites.desktop.x11_desktop.platform.system", return_value="Linux"), \
             patch("lurker_lab.suites.desktop.x11_desktop.subprocess.Popen", side_effect=AssertionError("must not launch")):
            result = run_desktop(self.request, workflow=lambda owner: True)
        self.assertEqual((result["status"], result["missing"], result["processes"]), ("blocked", ["xdotool"], []))

    def test_exhausted_global_x11_temporary_space_blocks_before_application_launch(self):
        data = self.root / "test-tool"
        data.write_bytes(b"unused preflight control")
        record = {"path": str(data), "sha256": sha256_file(data)}
        self.request.update(observer=record, tools=dict.fromkeys(("Xvfb", "xauth"), record))
        with patch("lurker_lab.suites.desktop.x11_desktop.platform.system", return_value="Linux"), \
             patch("lurker_lab.suites.desktop.x11_desktop.shutil.disk_usage", return_value=type("Volume", (), {"free": 0})()), \
             patch("lurker_lab.suites.desktop.x11_desktop.subprocess.Popen", side_effect=AssertionError("must not launch")):
            result = run_desktop(self.request)
        self.assertEqual((result["status"], result["reason"], result["processes"]), ("blocked", "native-x11-temporary-space", []))

    def test_openbsd_storage_and_native_trace_have_time_for_the_last_reopen(self):
        from lurker_lab.suites.bsd.bsd_desktop_trace import root_source
        from lurker_lab.suites.desktop.x11_desktop import storage_timeout

        with patch("lurker_lab.suites.desktop.x11_desktop.platform.system", return_value="OpenBSD"):
            self.request["timeout_seconds"] = storage_timeout("OpenBSD")
            self.assertEqual(self.request["timeout_seconds"], 900)
            self.assertIn("STORAGE_TIMEOUT=900", root_source("OpenBSD"))
            self.assertEqual(run_desktop(self.request, workflow=lambda owner: True)["status"], "blocked")
            self.request["timeout_seconds"] += 1
            with self.assertRaisesRegex(ValueError, "bounded"):
                run_desktop(self.request, workflow=lambda owner: True)
        self.assertEqual(storage_timeout("FreeBSD"), 300)

    def test_physical_mac_and_unbounded_requests_are_not_sent_to_x11(self):
        with patch("lurker_lab.suites.desktop.x11_desktop.platform.system", return_value="Darwin"):
            with self.assertRaisesRegex(ValueError, "native Unix"):
                run_desktop(self.request)
        self.request["timeout_seconds"] = 301
        with patch("lurker_lab.suites.desktop.x11_desktop.platform.system", return_value="Linux"):
            with self.assertRaisesRegex(ValueError, "bounded"):
                run_desktop(self.request)
