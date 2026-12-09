"""Check the window script and normal close with an inert native X11 window."""

import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.common.jobs import process_identity
from lurker_lab.suites.x11_desktop import run_desktop
import test_x11_probe_native as fixture


@unittest.skipUnless(platform.system() in {"Linux", "FreeBSD", "NetBSD", "OpenBSD", "DragonFly"}
                     and all(fixture.tool(name) for name in ("cc", "Xvfb", "xauth")), "native Unix X11 tools are required; Mac excluded")
class NativeDesktopScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(fixture.NativeX11ProbeTests.doClassCleanups)
        fixture.NativeX11ProbeTests.setUpClass()
        cls.native = fixture.NativeX11ProbeTests

    def setUp(self):
        self.root = self.native.root / self._testMethodName
        self.root.mkdir(mode=0o700)
        self.request = {"schema": 1, "root": str(self.root / "display"), "binary": str(self.native.fixture),
                        "binary_sha256": sha256_file(self.native.fixture), "uid": os.getuid(),
                        "observer": self.record(self.native.observer),
                        "tools": {"Xvfb": self.record(fixture.tool("Xvfb")), "xauth": self.record(fixture.tool("xauth"))}, "timeout_seconds": 60,
                        "environment": {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}}

    def record(self, path):
        return {"path": str(path), "sha256": sha256_file(path)}

    def execute(self, *, refuse_app_birth=False):
        native_popen = subprocess.Popen
        owned = []

        def launch(*args, **kwargs):
            process = native_popen(*args, **kwargs)
            owned.append(process)
            if args[0][0] == self.request["binary"]:
                self.app_pid = process.pid
            return process

        def birth(pid, timezone):
            if refuse_app_birth and pid == getattr(self, "app_pid", None):
                # Allow this inert fixture to map its native window before the
                # simulated observer deadline. Never signal the application.
                import time
                time.sleep(0.2)
                raise subprocess.TimeoutExpired("native birth observer", 10)
            return process_identity(pid, timezone)

        def cleanup():
            for process in reversed(owned):
                if process.poll() is None:
                    process.terminate()  # Inert test application or private test X server only.
                process.wait(timeout=10)
        self.addCleanup(cleanup)
        with patch("lurker_lab.suites.x11_desktop.subprocess.Popen", side_effect=launch), \
             patch("lurker_lab.suites.x11_desktop.process_identity", side_effect=birth):
            return run_desktop(self.request)

    def test_unavailable_app_birth_keeps_its_original_handle_for_normal_close(self):
        result = self.execute(refuse_app_birth=True)
        self.assertEqual((result["status"], result["reason"], result["cleanup"], result["retained"]),
                         ("failed", "desktop-application-birth-unavailable", "clean", []), result)
        self.assertTrue(result["observations"]["normal_close_sent"])
        self.assertEqual(result["observations"]["desktop_exit"], 0)

    def test_script_captures_pixels_closes_normally_and_reaps_children(self):
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"], result["retained"]), ("passed", "clean", []), result)
        observed = result["observations"]
        self.assertEqual((result["scope"], observed["font_readability"]), ("window-lifecycle", "unverified"))
        self.assertNotIn("font", [item["role"] for item in result["queries"]])
        self.assertTrue(observed["normal_close_sent"])
        self.assertEqual(observed["desktop_exit"], 0)
        self.assertEqual((self.root / "display/home/ordinary-close.txt").read_text(), "WM_DELETE_WINDOW\n")

    def test_failed_frame_observation_still_closes_the_application_normally(self):
        observer = self.root / "refused-frame-observer"
        observer.write_text("#!" + sys.executable + "\nimport os,sys\n"
                            "if sys.argv[1]=='snapshot' and sys.argv[-1].endswith('rendered-frame.ppm'):\n"
                            " print('{\"found\":false}');raise SystemExit(2)\n"
                            "os.execv(" + repr(self.native.observer) + ", [" + repr(self.native.observer) + "]+sys.argv[1:])\n")
        observer.chmod(0o700)
        self.request["observer"] = self.record(observer)
        result = self.execute()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("failed", "desktop-window-changed", "clean"), result)
        self.assertTrue(result["observations"]["normal_close_sent"])
        self.assertEqual(result["observations"]["desktop_exit"], 0)

    def test_refused_close_retains_the_original_app_and_server_without_terminating_them(self):
        launcher = self.root / "no-close-fixture"
        marker = self.root / "should-not-exist"
        launcher.write_text("#!" + sys.executable + "\nimport os\nos.execv(" + repr(str(self.native.fixture)) + ", ["
                            + repr(str(self.native.fixture)) + ", 'no-close', " + repr(str(marker)) + "])\n")
        launcher.chmod(0o700)
        self.request.update(binary=str(launcher), binary_sha256=sha256_file(launcher))
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"]), ("failed", "retained"), result)
        self.assertEqual({item["role"] for item in result["retained"]}, {"desktop", "server"})
        self.assertIsNone(result["observations"]["desktop_exit"])
        self.assertFalse(result["observations"]["normal_close_sent"])
        self.assertFalse(marker.exists())
