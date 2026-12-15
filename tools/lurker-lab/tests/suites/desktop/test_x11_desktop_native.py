"""Check the window script and normal close with an inert native X11 window."""

import os
import json
import hashlib
from pathlib import Path
import platform
import subprocess
import sys
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.suites.desktop.x11_desktop import run_desktop
from desktop import test_x11_probe_native as fixture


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

    def execute(self, *, refuse_app_birth=False, workflow=None):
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
        with patch("lurker_lab.suites.desktop.x11_desktop.subprocess.Popen", side_effect=launch), \
             patch("lurker_lab.suites.desktop.x11_desktop.process_identity", side_effect=birth):
            return run_desktop(self.request, workflow=workflow)

    def input_tool(self):
        selected = fixture.tool("xdotool")
        if selected is None:
            self.skipTest("native xdotool is required for scripted input")
        self.request["tools"]["xdotool"] = self.record(selected)

    def test_scripted_input_discards_app_output_and_preserves_only_fixed_input_facts(self):
        self.input_tool()
        secret = b"Private-desktop-output-control-219139!"
        launcher = self.root / "private-output-fixture"
        launcher.write_text("#!" + sys.executable + "\nimport os\n"
                            "os.write(1," + repr(secret) + ");os.write(2," + repr(secret.hex().encode()) + ")\n"
                            "os.execv(" + repr(str(self.native.fixture)) + ", [" + repr(str(self.native.fixture)) + "])\n")
        launcher.chmod(0o700)
        self.request.update(binary=str(launcher), binary_sha256=sha256_file(launcher))

        def workflow(owner):
            owner.dispatch({"action": "text", "text": secret})
            owner.dispatch({"action": "key", "key": "tab"})
            return True

        result = self.execute(workflow=workflow)
        self.assertEqual((result["status"], result["scope"], result["cleanup"], result["application_output"]),
                         ("passed", "scripted-input", "clean", "discard"), result)
        self.assertEqual([value["status"] for value in result["inputs"]], ["passed", "passed"])
        display = self.root / "display"
        self.assertEqual(result, json.loads((display / "result.json").read_bytes()))
        for path in display.rglob("*"):
            if path.is_file():
                self.assertNotIn(secret, path.read_bytes())
                self.assertNotIn(secret.hex().encode(), path.read_bytes())
        self.assertFalse(any("desktop.log" in path.name or "desktop.stderr" in path.name for path in display.iterdir()))

    def test_input_timeout_freezes_failure_and_keeps_the_app_and_display_until_original_input_exits(self):
        self.input_tool()
        selected = self.request["tools"]["xdotool"]["path"]
        delayed = self.root / "xdotool"
        delayed.write_text("#!" + sys.executable + "\n"
                           "import hashlib,json,pathlib,subprocess,os,time,sys\n"
                           "time.sleep(2)\n"
                           "first=pathlib.Path('result.json').read_bytes();state=json.loads(first)\n"
                           "live=True\n"
                           "for record in state['retained']:\n"
                           " value=subprocess.run(['/bin/ps','-p',str(record['pid']),'-o','lstart='],capture_output=True,text=True)\n"
                           " live=live and value.returncode==0 and value.stdout.strip()==record['signature']\n"
                           "pathlib.Path('pending-input-proof.json').write_text(json.dumps({'live':live,'roles':sorted(record['role'] for record in state['retained']),'first_sha256':hashlib.sha256(first).hexdigest()}))\n"
                           "os.execv(" + repr(selected) + ", [" + repr(selected) + "]+sys.argv[1:])\n")
        delayed.chmod(0o700)
        self.request["tools"]["xdotool"] = self.record(delayed)

        def workflow(owner):
            owner.dispatch({"action": "text", "text": b"Private-late-input-3931!"}, timeout_seconds=1)
            self.fail("timed-out input cannot complete the workflow")

        first = self.execute(workflow=workflow)
        display = self.root / "display"
        self.assertEqual((first["status"], first["reason"], first["cleanup"]),
                         ("failed", "desktop-input-deadline", "retained"), first)
        self.assertEqual(first, json.loads((display / "result.json").read_bytes()))
        proof = json.loads((display / "pending-input-proof.json").read_bytes())
        self.assertTrue(proof["live"])
        self.assertEqual(proof["roles"], ["desktop", "desktop-input", "server"])
        self.assertEqual(proof["first_sha256"], hashlib.sha256((display / "result.json").read_bytes()).hexdigest())
        eventual = json.loads((display / "eventual.json").read_bytes())
        self.assertEqual((eventual["status"], eventual["cleanup"], eventual["retained"], eventual["observations"]["desktop_exit"]),
                         ("failed", "clean", [], 0), eventual)
        self.assertTrue(eventual["observations"]["normal_close_sent"])
        self.assertEqual(eventual["input_terminals"][0]["exit"], 0)
        self.assertTrue(eventual["input_terminals"][0]["output_eof"])

    def test_unavailable_app_birth_keeps_its_original_handle_for_normal_close(self):
        result = self.execute(refuse_app_birth=True)
        self.assertEqual((result["status"], result["reason"], result["cleanup"], result["retained"]),
                         ("failed", "desktop-application-birth-unavailable", "clean", []), result)
        self.assertTrue(result["observations"]["normal_close_sent"])
        self.assertEqual(result["observations"]["desktop_exit"], 0)

    def test_script_verifies_response_closes_normally_and_reaps_children(self):
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"], result["retained"]), ("passed", "clean", []), result)
        observed = result["observations"]
        self.assertEqual(result["scope"], "window-lifecycle")
        self.assertEqual(observed["window"], observed["window_reply"])
        self.assertFalse(list(self.root.rglob("*.ppm")))
        self.assertNotIn("font", [item["role"] for item in result["queries"]])
        self.assertTrue(observed["normal_close_sent"])
        self.assertEqual(observed["desktop_exit"], 0)
        self.assertEqual((self.root / "display/home/ordinary-close.txt").read_text(), "WM_DELETE_WINDOW\n")

    def test_failed_window_response_still_closes_the_application_normally(self):
        observer = self.root / "refused-ping-observer"
        observer.write_text("#!" + sys.executable + "\nimport os,sys\n"
                            "if sys.argv[1]=='ping':\n"
                            " print('{\"found\":false}');raise SystemExit(2)\n"
                            "os.execv(" + repr(self.native.observer) + ", [" + repr(self.native.observer) + "]+sys.argv[1:])\n")
        observer.chmod(0o700)
        self.request["observer"] = self.record(observer)
        result = self.execute()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("failed", "desktop-window-changed-or-unresponsive", "clean"), result)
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
