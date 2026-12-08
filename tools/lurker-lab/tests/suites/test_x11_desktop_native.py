"""Run the actual desktop script with an inert X11 app and a fixed OCR control."""

import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.x11_desktop import run_desktop
import test_x11_probe_native as fixture
from test_desktop_font import tsv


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
        self.ocr = self.root / "fixed-font-control"
        self.ocr.write_text("#!" + sys.executable + "\nimport sys\nsys.stderr.write('Estimating resolution as 150\\n')\nsys.stdout.buffer.write(" + repr(tsv()) + ")\n")
        self.ocr.chmod(0o700)
        self.english = self.root / "eng.traineddata"
        self.english.write_bytes(b"inert language data; OCR control does not interpret image content")
        self.request = {"schema": 1, "root": str(self.root / "display"), "binary": str(self.native.fixture),
                        "binary_sha256": sha256_file(self.native.fixture), "uid": os.getuid(),
                        "observer": self.record(self.native.observer), "traineddata": self.record(self.english),
                        "tools": {"Xvfb": self.record(fixture.tool("Xvfb")), "xauth": self.record(fixture.tool("xauth")),
                                  "tesseract": self.record(self.ocr)}, "timeout_seconds": 60,
                        "environment": {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}}

    def record(self, path):
        return {"path": str(path), "sha256": sha256_file(path)}

    def execute(self):
        native_popen = subprocess.Popen
        owned = []

        def launch(*args, **kwargs):
            process = native_popen(*args, **kwargs)
            owned.append(process)
            return process

        def cleanup():
            for process in reversed(owned):
                if process.poll() is None:
                    process.terminate()  # Inert test application or private test X server only.
                process.wait(timeout=10)
        self.addCleanup(cleanup)
        with patch("lurker_lab.suites.x11_desktop.subprocess.Popen", side_effect=launch):
            return run_desktop(self.request)

    def test_script_captures_pixels_checks_labels_closes_normally_and_reaps_children(self):
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"], result["retained"]), ("passed", "clean", []), result)
        observed = result["observations"]
        self.assertTrue(observed["font"]["readable"])
        self.assertTrue(observed["normal_close_sent"])
        self.assertEqual(observed["desktop_exit"], 0)
        self.assertEqual((self.root / "display/home/ordinary-close.txt").read_text(), "WM_DELETE_WINDOW\n")

    def test_failed_font_assertion_still_closes_the_application_normally(self):
        self.ocr.write_text("#!" + sys.executable + "\nimport sys\nsys.stdout.buffer.write(" + repr(tsv(labels=("Location",))) + ")\n")
        self.request["tools"]["tesseract"] = self.record(self.ocr)
        result = self.execute()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("failed", "desktop-font-unreadable", "clean"), result)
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
