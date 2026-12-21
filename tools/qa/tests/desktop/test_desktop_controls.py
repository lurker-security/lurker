"""Synthetic screens for the S09 X11 control checks."""

import struct
import unittest
from unittest.mock import Mock, patch
import zlib

from lurker_lab.suites.desktop import desktop_controls as controls
from lurker_lab.suites.desktop.x11_input import x11_input_command
from lurker_lab.suites.desktop.x11_input_owner import DesktopInputUnavailable


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(rows, *, width=1160):
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, 820, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 1)) + chunk(b"IEND", b""))


def image(tab="vault", row=133, *, scale=1, light=False, markers=()):
    """Draw rectangles for the tab, rail, selected action, heading and controls."""
    stride = 1 + 1160 * 3
    rows = bytearray((b"\0" + bytes.fromhex("f2f3f5" if light else "1d1d1f") * 1160) * 820)

    def rect(x, y, w, h, color):
        for i in range(y, y + h):
            start = stride * i + 1 + 3 * x
            rows[start:start + w * 3] = bytes.fromhex(color) * w

    rect(0, 0, round(248 * scale), 820, "171719" if light else "151517")
    rect({"vault": 420, "directory": 545, "file": 670, "shredder": 795}[tab], 20, 110, 32, "414145")
    if row is not None:
        rect(12, round(row * scale) - 15, 180, 30, "891e29")
        rect(round(300 * scale), round(105 * scale), 50 + row // 5, 12, "f7f6f5")
    if tab in {"file", "shredder"}:
        rect(295, 188, 750, 68, "321d21")
    if tab == "shredder":
        rect(910, 759, 205, 44, "444347")
    for x, y, color in markers:
        rect(x - 16, y - 10, 32, 20, color)
    return png(rows)


def screens(system):
    if system == "Linux":
        yield image(markers=[(832, 270, "bd2531")])
        yield image(markers=[(972, 270, "bd2531")])
        yield image(markers=[(832, 270, "bd2531")])
    else:
        yield image()
    position = {"Linux": 673, "FreeBSD": 576, "NetBSD": 526, "OpenBSD": 526, "DragonFly": 628}[system]
    yield image(scale=0.9)
    yield image(scale=0.9, markers=[(730, position, "404044")])
    yield image(scale=0.9, markers=[(720, position - 36, "101012")])
    yield image(scale=0.9)
    if system in {"Linux", "FreeBSD"}:
        maintenance = [323, 361, 521, 559, 597, 635, 871, 909]
        if system == "Linux":
            maintenance.append(947)
    else:
        maintenance = {"NetBSD": [445, 643, 681], "OpenBSD": [445, 681, 719], "DragonFly": []}[system]
    for row in [133, 171, 209, 247, 285, *maintenance]:
        yield image(row=row, scale=0.8)
    yield image()
    if system == "DragonFly":
        yield image("directory", None)
    else:
        for row in (133, 171, 209):
            yield image("directory", row)
    yield image("file")
    yield image("file", markers=[(1020, 343, "402120")])
    yield image("file")
    for color in ("101012", "bd2030", "101012"):
        yield image("file", markers=[(950, 716, "2b2b2e"), (500, 716, color)])
    yield image("file")
    yield image("file")
    yield image("file", markers=[(310, 254, "ff796b")])
    yield image("file")
    yield image("file", 171)
    yield image("file", 171, markers=[(310, 254, "ed7768")])
    yield image("file", 171)
    for row in (171, 251, 289, 327, 407, 487, 525, 563, 643, 681, 761, 841):
        yield image("file", row, scale=0.9)
    for scale in (1, 1.1, 1):
        yield image("file", scale=scale)
    yield image("shredder")
    yield image("shredder", 171)
    yield image("shredder", 171)


def appearance_screens():
    yield image()
    yield image("file")
    yield image("file", light=True)
    yield image("file", light=True, markers=[(172, 119, "3c3c41")])
    yield image("file", markers=[(172, 82, "3c3c41")])
    yield image("file", markers=[(172, 157, "3c3c41")])
    yield image("file")


class ControlChecks(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(controls.platform, "system", return_value="Linux"))

    def test_all_native_forms_and_only_synthetic_input(self):
        window = {"pid": 1234, "height": 820, "width": 1160, "found": True,
                  "completed": True, "visible": True, "window": "0x21"}
        for system in ("Linux", "FreeBSD", "OpenBSD", "NetBSD", "DragonFly"):
            with self.subTest(system=system), patch.object(controls.platform, "system", return_value=system):
                owner = Mock()
                capture = Mock(side_effect=screens(system))
                saved = {}
                images = controls.exercise_controls(owner, capture, save=saved.__setitem__)
                self.assertEqual(saved, images)
                self.assertEqual(tuple(images), controls.SCREENSHOTS)
                self.assertEqual(len(set(images.values())), len(images))
                requests = [c.args[0] for c in owner.dispatch.call_args_list]
                commands = [x11_input_command("/usr/bin/xdotool", window, req) for req in requests]
                self.assertEqual([c.stdin for c in commands if c.stdin], [b"qa-sample.txt", b"qa-copy.age"])
                selections = [c.kwargs["expected_selection"] for c in owner.checkpoint.call_args_list if c.kwargs]
                self.assertEqual(selections, [b"qa-sample.txt", b"qa-copy.age",
                                               b"Invalid arguments for encrypt. Run lurker encrypt --help."])
                clicks = [(req["x"], req["y"]) for req in requests if req["action"] == "click"]
                self.assertEqual([x for x, y in clicks if y == 780], [850, 1004, 1004])
                self.assertEqual([req.get("key") for req in requests].count("escape"), 1)
                self.assertEqual((1020, 270) in clicks, system == "Linux")
                self.assertEqual(clicks.count((80, 171)), 2 if system == "DragonFly" else 3)
                self.assertEqual((80, 758) in clicks, system == "Linux")
                sidebar = [y for x, y in clicks[:clicks.index((1096, 29))] if x == 80]
                session = 353 if system in {"Linux", "FreeBSD"} else 292
                self.assertTrue(all(abs(y - session) > 15 for y in sidebar))
                self.assertEqual(owner.checkpoint.call_count, capture.call_count + len(selections))

    def test_recipient_selection_preserves_the_source_until_reset(self):
        frames = [image(), image("file"), image("file", markers=[(1030, 438, "101012")]),
                  image("file", markers=[(900, 360, "f7f6f5")]), image("file")]
        owner = Mock()
        images = controls.exercise_controls(owner, Mock(side_effect=frames), workflow="x11-recipient")
        self.assertEqual(tuple(images), controls.RECIPIENT)
        self.assertEqual([c.kwargs["expected_selection"] for c in owner.checkpoint.call_args_list if c.kwargs],
                         [b"qa-sample.txt", b"qa-copy.age", b"qa-sample.txt"])

    def test_appearance_has_a_separate_window_and_evidence(self):
        owner, saved = Mock(), {}
        images = controls.exercise_controls(owner, Mock(side_effect=appearance_screens()),
                                            save=saved.__setitem__, workflow="x11-appearance")
        self.assertEqual(saved, images)
        self.assertEqual(tuple(images), controls.APPEARANCE)
        self.assertEqual(len(set(images.values())), len(images))
        self.assertNotIn("text", [c.args[0]["action"] for c in owner.dispatch.call_args_list])

    def test_early_exit_identifies_the_last_verified_frame(self):
        owner, saved = Mock(), {}
        owner.checkpoint.side_effect = [{}, {}, {}, DesktopInputUnavailable("desktop-input-original-process-changed")]
        with self.assertRaisesRegex(DesktopInputUnavailable, "desktop-process-changed-after-light"):
            controls.exercise_controls(owner, Mock(side_effect=appearance_screens()),
                                       save=saved.__setitem__, workflow="x11-appearance")
        self.assertEqual(list(saved), ["light"])

    def test_wrong_window_image_and_metadata_never_reach_input(self):
        raw = b"\0" * (820 * 3481)
        valid = png(raw)
        for bad in (valid[:-1], valid + b"extra", valid[:-12] + chunk(b"tEXt", b"x") + valid[-12:],
                    png(raw, width=1280), png(raw + b"\0"), png(b"\1" + raw[1:]),
                    valid[:41] + b"bad" + valid[44:]):
            owner = Mock()
            with self.assertRaisesRegex(DesktopInputUnavailable, "desktop-controls-image"):
                controls.exercise_controls(owner, lambda: bad)
            owner.dispatch.assert_not_called()

    @patch.object(controls.time, "sleep")
    def test_stale_frame_stops_after_one_click(self, sleep):
        owner, capture = Mock(), Mock(return_value=image(markers=[(832, 270, "bd2531")]))
        with self.assertRaisesRegex(DesktopInputUnavailable, "desktop-controls-unprivileged"):
            controls.exercise_controls(owner, capture)
        owner.dispatch.assert_called_once_with({"action": "click", "x": 1020, "y": 270})
        self.assertLessEqual(capture.call_count, 11)

    @patch.object(controls.time, "sleep")
    def test_highlight_alone_does_not_prove_a_new_action(self, sleep):
        old = image("file")
        unchanged = controls._pixels(old)
        owner = Mock()
        rows = bytearray(unchanged)
        for y in range(161, 181):
            x = y * 3481 + 1 + 12 * 3
            rows[x:x + 120] = bytes.fromhex("891e29") * 40
        ui = controls._Controls(owner, Mock(return_value=png(rows)))
        with self.assertRaisesRegex(DesktopInputUnavailable, "desktop-controls-decrypt"):
            ui.actions(unchanged, (("decrypt", 171),))
        owner.dispatch.assert_called_once()

    @patch.object(controls.time, "sleep")
    def test_unchanged_override_stops_before_text_or_submit(self, sleep):
        owner = Mock()
        menu = image("file", markers=[(1020, 343, "402120")])
        unchecked = image("file", markers=[(950, 716, "2b2b2e")])
        ui = controls._Controls(owner, Mock(side_effect=[image("file"), menu, image("file")] + [unchecked] * 11))
        with self.assertRaisesRegex(DesktopInputUnavailable, "desktop-controls-override-on"):
            ui.file()
        self.assertEqual([c.args[0]["y"] for c in owner.dispatch.call_args_list], [36, 302, 343, 670, 716])

    @patch.object(controls.time, "sleep")
    def test_form_must_reset_before_a_refusal_check(self, sleep):
        owner = Mock()
        frames = [image("file", markers=[(1030, 438, "101012")]), image("file", markers=[(900, 360, "f7f6f5")])]
        retained = image("file", markers=[(580, 440, "f7f6f5")])
        ui = controls._Controls(owner, Mock(side_effect=frames + [retained] * 10))
        with self.assertRaisesRegex(DesktopInputUnavailable, "desktop-controls-reset"):
            ui.fields(controls._pixels(image("file")), recipient=True)
        self.assertEqual(owner.dispatch.call_args.args[0], {"action": "click", "x": 850, "y": 780})

    def test_lost_ownership_stops_before_capture_or_input(self):
        owner, capture = Mock(), Mock()
        owner.checkpoint.side_effect = DesktopInputUnavailable("desktop-input-window-changed")
        with self.assertRaisesRegex(DesktopInputUnavailable, "desktop-input-window-changed"):
            controls.exercise_controls(owner, capture)
        capture.assert_not_called()
        owner.dispatch.assert_not_called()

    def test_capture_errors_use_a_fixed_public_reason(self):
        owner = Mock()
        with self.assertRaises(DesktopInputUnavailable) as caught:
            controls.exercise_controls(owner, Mock(side_effect=OSError("private capture path")))
        self.assertEqual(str(caught.exception), "desktop-controls-observation")
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertIsNone(caught.exception.__cause__)
        owner.dispatch.assert_not_called()
