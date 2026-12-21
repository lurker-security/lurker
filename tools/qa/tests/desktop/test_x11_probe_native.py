"""Real private X11 windows on disposable Unix hosts; no application launch."""

import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
import zlib

from lurker_lab.suites.desktop.x11_capture import capture_window
from lurker_lab.suites.desktop.x11_probe import compile_x11_probe


def tool(name):
    path = os.environ.get("PATH", "") + ":/usr/X11R7/bin:/usr/X11R6/bin:/usr/pkg/bin:/usr/local/bin"
    return shutil.which(name, path=path)


@unittest.skipUnless(platform.system() in {"Linux", "FreeBSD", "NetBSD", "OpenBSD", "DragonFly"}
                     and all(tool(name) for name in ("cc", "Xvfb", "xauth")), "native Unix X11 tools are required; Mac excluded")
class NativeX11ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="x11-case-control-")
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        commands = []

        def query(argv):
            commands.append(argv)
            result = subprocess.run(argv, capture_output=True, timeout=30)
            if result.returncode:
                raise AssertionError(result.stderr.decode(errors="replace"))
            return {"exit": result.returncode}

        built = compile_x11_probe(cls.root / "observer", tool("cc"), query)
        cls.observer = built["path"]
        cls.capture_observer = {key: built[key] for key in ("path", "sha256")}
        cls.fixture = cls.root / "window-fixture"
        argv = commands[0].copy()
        argv[argv.index(str(cls.root / "observer/x11-probe.c"))] = str(Path(__file__).parents[1] / "fixtures/x11-window.c")
        argv[argv.index("-o") + 1] = str(cls.fixture)
        query(argv)
        number = next(n for n in range(187, 287) if not Path(f"/tmp/.X{n}-lock").exists()
                      and not Path(f"/tmp/.X11-unix/X{n}").exists())
        cls.display = ":" + str(number)
        cls.environment = {key: value for key, value in os.environ.items() if not key.startswith("LD_")}
        cls.environment.update(DISPLAY=cls.display, XAUTHORITY=str(cls.root / "Xauthority"))
        subprocess.run([tool("xauth"), "-f", cls.environment["XAUTHORITY"]],
                       input=("add " + cls.display + " MIT-MAGIC-COOKIE-1 " + secrets.token_hex(16) + "\n").encode(),
                       capture_output=True, check=True, timeout=10)
        cls.server_log = (cls.root / "server.log").open("wb")
        cls.addClassCleanup(cls.server_log.close)
        cls.server = subprocess.Popen([tool("Xvfb"), cls.display, "-screen", "0", "1280x900x24", "-nolisten", "tcp",
                                       "-auth", cls.environment["XAUTHORITY"], "-noreset"], env=cls.environment,
                                      stdin=subprocess.DEVNULL, stdout=cls.server_log, stderr=subprocess.STDOUT)

        def stop():
            if cls.server.poll() is None:
                cls.server.terminate()
            cls.server.wait(timeout=10)
        cls.addClassCleanup(stop)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            result = subprocess.run([cls.observer, "ready"], env=cls.environment, capture_output=True, timeout=3)
            if result.returncode == 0:
                return
            if cls.server.poll() is not None:
                raise AssertionError((cls.root / "server.log").read_text(errors="replace"))
            time.sleep(0.05)
        raise AssertionError("private native X11 display did not become ready")

    def setUp(self):
        self.directory = self.root / self._testMethodName
        self.directory.mkdir(mode=0o700)
        self.marker = self.directory / "ordinary-close.txt"

    def launch(self, mode="normal"):
        process = subprocess.Popen([str(self.fixture), mode, str(self.marker)], env=self.environment,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def stop():
            if process.poll() is None:
                process.terminate()  # Only the inert negative-control fixture; never Lurker.
            process.wait(timeout=5)
        self.addCleanup(stop)
        return process

    def observe(self, process, action="identity", *, wait=True):
        argv = [self.observer, action, str(process.pid)]
        deadline = time.monotonic() + (3 if wait else 0)
        while True:
            result = subprocess.run(argv, env=self.environment, capture_output=True, timeout=5)
            value = json.loads(result.stdout)
            if value.get("found") or time.monotonic() >= deadline:
                return result.returncode, value
            time.sleep(0.05)

    def test_ping_requires_a_reply_from_the_same_window(self):
        process = self.launch()
        code, window = self.observe(process)
        self.assertEqual(code, 0)
        self.assertEqual(self.observe(process, "ping"), (0, window))
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_mismatched_ping_is_not_a_response(self):
        process = self.launch("wrong-ping")
        code, result = self.observe(process, "ping")
        self.assertEqual((code, result["completed"]), (1, False))
        self.assertIsNone(process.poll())

    def test_normal_close_is_delivered_as_a_client_event_and_the_child_exits_zero(self):
        process = self.launch()
        code, value = self.observe(process, "close")
        self.assertEqual((code, value["completed"]), (0, True))
        self.assertEqual(process.wait(timeout=5), 0)
        self.assertEqual(self.marker.read_text(), "WM_DELETE_WINDOW\n")

    def test_identity_reports_the_live_window_without_capturing_pixels_or_closing_it(self):
        process = self.launch()
        before = set(self.directory.iterdir())
        code, value = self.observe(process, "identity")
        self.assertEqual((code, value["pid"], value["visible"], value["width"], value["height"], value["completed"]),
                         (0, process.pid, True, 640, 480, True))
        self.assertRegex(value["window"], r"^0x[1-9a-f][0-9a-f]*$")
        self.assertEqual(set(self.directory.iterdir()), before)
        self.assertIsNone(process.poll())
        self.assertFalse(self.marker.exists())

    def test_wrong_pid_cannot_be_read_or_closed(self):
        process = self.launch("wrong-pid")
        time.sleep(0.1)
        for action in ("ping", "identity", "selection-matches", "close"):
            code, value = self.observe(process, action, wait=False)
            self.assertEqual((code, value), (2, {"found": False}))
        self.assertIsNone(process.poll())
        self.assertFalse(self.marker.exists())
        self.assertFalse((self.directory / "frame.ppm").exists())

    def test_missing_normal_close_protocol_never_falls_back_to_destroy_or_kill(self):
        process = self.launch("no-close")
        code, value = self.observe(process, "close")
        self.assertEqual((code, value["found"], value["completed"]), (1, True, False))
        self.assertIsNone(process.poll())
        self.assertFalse(self.marker.exists())

    def test_drop_only_the_named_private_sample_on_the_focused_window(self):
        process = self.launch("drop")
        code, window = self.observe(process, "ping")
        self.assertEqual(code, 0)
        display, folder = self.directory / "display", self.directory / "payload"
        for path in display, folder:
            path.mkdir(mode=0o700)
        os.link(self.environment["XAUTHORITY"], display / "Xauthority")

        def drop(target=window["window"]):
            result = subprocess.run([self.observer, "drop-sample", str(process.pid), target], cwd=display,
                                    env=self.environment, capture_output=True, timeout=5)
            self.assertIsNone(process.poll(), result.stdout)
            return result

        sample = folder / "qa-sample"
        sample.symlink_to(display / "Xauthority")
        self.assertNotEqual(drop().returncode, 0)
        sample.unlink()
        sample.write_bytes(b"private input")
        sample.chmod(0o600)
        self.assertNotEqual(drop("0x1").returncode, 0)
        alias = folder / "alias"
        os.link(sample, alias)
        self.assertNotEqual(drop().returncode, 0)
        alias.unlink()
        self.assertFalse(self.marker.exists())
        result = drop()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.marker.read_bytes(), (sample.as_uri() + "\r\n").encode("ascii"))
        self.assertNotIn(b"qa-sample", result.stdout + result.stderr)
        self.assertEqual(sample.read_bytes(), b"private input")

    def test_capture_returns_only_the_verified_window_as_rgb_png(self):
        process = self.launch("form")
        code, window = self.observe(process, "ping")
        self.assertEqual(code, 0)
        before = set(self.root.rglob("*"))
        png = capture_window(self.capture_observer, self.environment, window, self.root)
        self.assertEqual(png, capture_window(self.capture_observer, self.environment, window, self.root))
        self.assertEqual(set(self.root.rglob("*")), before)
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        offset = 8
        chunks = {}
        for name in (b"IHDR", b"IDAT", b"IEND"):
            size, kind = struct.unpack_from(">I4s", png, offset)
            self.assertEqual(kind, name)
            offset += 8
            chunks[name] = png[offset:offset + size]
            offset += size
            self.assertEqual(struct.unpack_from(">I", png, offset)[0], zlib.crc32(name + chunks[name]))
            offset += 4
        self.assertEqual((offset, chunks[b"IEND"]), (len(png), b""))
        self.assertEqual(struct.unpack(">IIBBBBB", chunks[b"IHDR"]), (1160, 820, 8, 2, 0, 0, 0))
        top = b"\0" + b"\x12\x34\xab" * 580 + bytes(580 * 3)
        expected = top * 410 + bytes((1 + 1160 * 3) * 410)
        self.assertTrue(zlib.decompress(chunks[b"IDAT"]) == expected)
        self.assertEqual(self.observe(process, "close")[0], 0)
        self.assertEqual(process.wait(timeout=5), 0)

    def test_capture_refuses_wrong_owner_window_or_dimensions_and_a_second_window(self):
        process = self.launch("form")
        code, window = self.observe(process, "ping")
        self.assertEqual(code, 0)
        for other in ({"window": "0xffffffff"}, {"pid": os.getpid()}):
            with self.assertRaises(ValueError):
                capture_window(self.capture_observer, self.environment, window | other, self.root)
        overlay = self.launch()
        code, overlay_window = self.observe(overlay, "ping")
        self.assertEqual(code, 0)
        with self.assertRaises(ValueError):
            capture_window(self.capture_observer, self.environment, window, self.root)
        self.assertEqual(self.observe(process, "close")[0], 0)
        process.wait(timeout=5)
        with self.assertRaises(ValueError):
            capture_window(self.capture_observer, self.environment, overlay_window | {"width": 1160, "height": 820}, self.root)

    def test_capture_rejects_a_blank_form(self):
        process = self.launch("blank-form")
        code, window = self.observe(process, "ping")
        self.assertEqual(code, 0)
        with self.assertRaisesRegex(ValueError, "blank"):
            capture_window(self.capture_observer, self.environment, window, self.root)

    def test_capture_requires_private_authority_and_never_accepts_a_filename(self):
        process = self.launch("form")
        code, window = self.observe(process, "ping")
        self.assertEqual(code, 0)
        command = [self.observer, "capture-window", str(process.pid), window["window"]]
        destination = self.directory / "refused.png"
        for directory, extra in ((self.directory, []), (self.root, [str(destination)])):
            result = subprocess.run(command + extra, cwd=directory, env=self.environment,
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout), (64, b""))
        self.assertFalse(destination.exists())

    def test_probe_refuses_arbitrary_capture_destinations(self):
        result = subprocess.run([self.observer, "snapshot", "2", str(self.directory / "refused.ppm")],
                                env=self.environment, capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 64)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_invalid_pid_is_rejected_before_contacting_a_window(self):
        for pid in ("0", "-1", "2x", "999999999999999999999"):
            result = subprocess.run([self.observer, "close", pid], env=self.environment, capture_output=True, timeout=3)
            self.assertEqual((result.returncode, result.stdout), (64, b""))

    def test_identity_rejects_a_capture_destination(self):
        frame = self.directory / "unexpected.ppm"
        result = subprocess.run([self.observer, "identity", "2", str(frame)], env=self.environment,
                                capture_output=True, timeout=3)
        self.assertEqual((result.returncode, result.stdout), (64, b""))
        self.assertFalse(frame.exists())

    def test_probe_rejects_obsolete_image_observers(self):
        for action in ('snapshot', 'linux-create-state', 'linux-manage-state', 'netbsd-manage-state', 'openbsd-manage-state'):
            result = subprocess.run([self.observer, action, '2'], env=self.environment, capture_output=True, timeout=3)
            self.assertEqual((result.returncode, result.stdout), (64, b''))
