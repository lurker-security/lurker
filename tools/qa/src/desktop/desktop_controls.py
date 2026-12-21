"""Check the installed desktop controls on a private X11 display."""

import platform
import struct
import time
import zlib

from .x11_input_owner import DesktopInputUnavailable


SCREENSHOTS = ("vault", "vault-options", "directory", "file", "light", "file-recipient",
               "file-refusal", "file-zoom", "shredder")
TABS = {"vault": 474, "directory": 600, "file": 724, "shredder": 850}
# The Mode and Credential rows change the height of the Create form.
# Each pair gives the center of Advanced options and the Filesystem selector at 100%.
VAULT_ROWS = {"Linux": (635, 748), "FreeBSD": (585, 640), "DragonFly": (585, 698),
              "NetBSD": (529, 584), "OpenBSD": (529, 584)}
STRIDE = 1 + 1160 * 3


def _pixels(png):
    """Read only the fixed 1160 by 820 RGB image from the window observer."""
    invalid = DesktopInputUnavailable("desktop-controls-image")
    if type(png) is not bytes or len(png) > 4 * 1024**2 or not png.startswith(b"\x89PNG\r\n\x1a\n"):
        raise invalid
    offset = 8
    for tag in (b"IHDR", b"IDAT", b"IEND"):
        count = int.from_bytes(png[offset:offset + 4], "big")
        end = offset + 8 + count
        if (end + 4 > len(png) or png[offset + 4:offset + 8] != tag
                or zlib.crc32(png[offset + 4:end]) != int.from_bytes(png[end:end + 4], "big")):
            raise invalid
        value = png[offset + 8:end]
        if tag == b"IHDR" and value != struct.pack(">IIBBBBB", 1160, 820, 8, 2, 0, 0, 0):
            raise invalid
        if tag == b"IDAT":
            decoder = zlib.decompressobj()
            try:
                rows = decoder.decompress(value, 820 * STRIDE + 1)
            except zlib.error:
                raise invalid from None
            if not decoder.eof or decoder.unused_data or len(rows) != 820 * STRIDE or any(rows[::STRIDE]):
                raise invalid
        offset = end + 4
    if value or offset != len(png):
        raise invalid
    return rows


def _area(rows, x, y, width, height):
    start = y * STRIDE + 1 + 3 * x
    return b"".join(rows[index:index + 3 * width] for index in range(start, start + height * STRIDE, STRIDE))


def _paint(rows, x, y, color):
    """Check a patch of solid color away from text and rounded corners."""
    return _area(rows, x - 8, y - 5, 16, 10).count(bytes.fromhex(color)) >= 90


def _title(rows, scale=1):
    return _area(rows, round(294 * scale), round(96 * scale), 430, round(47 * scale))


def _page(rows, tab, *, row=133, empty=False):
    return (_paint(rows, TABS[tab], 25, "414145")
            and _paint(rows, 22, row, "151517" if empty else "891e29")
            and _paint(rows, 270, 125, "1d1d1f") and (empty or max(_title(rows)) > 180))


def _warning(rows):
    # Count the orange pixels in the error heading. Allow for font smoothing.
    heading = _area(rows, 275, 240, 180, 40)
    return sum(red > 175 and red - green > 60 and 0 <= green - blue < 40
               for red, green, blue in zip(heading[::3], heading[1::3], heading[2::3])) >= 12


def _vault_actions(system):
    # Skip Sessions. Selecting it would query the host for live volumes.
    yield from (("open", 171), ("close", 209), ("mount", 247), ("unmount", 285))
    if system in {"Linux", "FreeBSD"}:
        yield from (("suspend", 323), ("resume", 361), ("add-key", 521), ("remove-key", 559),
                    ("change-key", 597), ("test-key", 635), ("backup", 871), ("restore", 909))
        if system == "Linux":
            yield "repair", 947
    if system in {"NetBSD", "OpenBSD"}:
        # NetBSD has no Generate key file row in Vault.
        backup = 643 if system == "NetBSD" else 681
        yield from (("change-key", 445), ("backup", backup), ("restore", backup + 38))


class _Controls:
    def __init__(self, owner, capture):
        self.owner = owner
        self.capture = capture
        self.images = {}

    def click(self, x, y):
        self.owner.dispatch({"action": "click", "x": x, "y": y})

    def key(self, key):
        self.owner.dispatch({"action": "key", "key": key})

    def read_back(self, x, y, expected):
        self.click(x, y)
        self.key("select-all")
        self.key("copy")
        self.owner.checkpoint(expected_selection=expected)

    def observe(self, label, ready):
        # Wait for a redraw. Never repeat an input command.
        for _ in range(10):
            self.owner.checkpoint()
            png = self.capture()
            rows = _pixels(png)
            if ready(rows):
                if label in SCREENSHOTS:
                    self.images[label] = png
                return rows
            time.sleep(0.1)
        raise DesktopInputUnavailable("desktop-controls-" + label)

    def actions(self, rows, actions, scale=1):
        for name, y in actions:
            y = round(y * scale)
            before = _title(rows, scale)
            self.click(80, y)
            rows = self.observe(name, lambda r: _paint(r, 22, y, "891e29")
                                and max(_title(r, scale)) > 180 and _title(r, scale) != before)
        return rows

    def vault(self, system):
        def mode(rows, x):
            return _paint(rows, x, 270, "bd2531")

        self.observe("vault", lambda r: _page(r, "vault") and (system != "Linux" or mode(r, 831)))
        if system == "Linux":
            self.click(1020, 270)
            self.observe("unprivileged", lambda r: mode(r, 972) and not mode(r, 831))
            self.click(880, 270)
            self.observe("privileged", lambda r: mode(r, 831) and not mode(r, 972))

        # At 90% the default filesystem is visible on each host.
        self.click(1040, 36)
        self.observe("smaller", lambda r: _paint(r, 238, 120, "1d1d1f"))
        advanced, filesystem = (round(y * 0.9) for y in VAULT_ROWS[system])
        self.click(355, advanced)
        self.observe("advanced", lambda r: _paint(r, 730, filesystem, "404044"))
        self.click(650, filesystem)
        self.observe("vault-options", lambda r: _paint(r, 720, filesystem - 36, "101012"))
        self.click(248, 140)
        self.observe("options-closed", lambda r: not _paint(r, 720, filesystem - 36, "101012"))
        # At 80% the entire Metadata group fits without scrolling.
        self.click(1054, 32)
        rows = self.observe("compact", lambda r: _paint(r, 210, 120, "1d1d1f"))
        self.actions(rows, _vault_actions(system), scale=0.8)
        self.click(1096, 29)
        self.observe("normal", lambda r: _paint(r, 240, 35, "151517"))

    def appearance(self):
        self.click(189, 36)
        self.observe("light", lambda r: _paint(r, 270, 125, "f2f3f5") and _paint(r, 22, 90, "171719"))
        self.click(220, 36)
        self.observe("light-choice", lambda r: _paint(r, 172, 119, "3c3c41"))
        self.click(172, 82)
        self.click(220, 36)
        self.observe("system-choice", lambda r: _paint(r, 172, 82, "3c3c41"))
        self.key("down")
        self.key("down")
        self.observe("dark-choice", lambda r: _paint(r, 172, 157, "3c3c41"))
        self.key("return")
        self.observe("dark", lambda r: _page(r, "file") and not _paint(r, 172, 157, "3c3c41"))

    def file_options(self):
        self.click(950, 302)
        self.observe("method-menu", lambda r: _paint(r, 1020, 343, "402120"))
        self.click(930, 343)
        self.observe("age", lambda r: not _paint(r, 1020, 343, "402120"))
        self.click(355, 670)
        options = self.observe("file-options", lambda r: _paint(r, 950, 716, "2b2b2e"))
        unchecked = _area(options, 480, 705, 40, 21)
        self.click(910, 716)
        self.observe("override-on", lambda r: _area(r, 480, 705, 40, 21) != unchecked)
        self.click(890, 716)
        self.observe("override-off", lambda r: _area(r, 480, 705, 40, 21) == unchecked)
        self.click(355, 670)
        self.observe("basic", lambda r: _paint(r, 950, 716, "1d1d1f"))

    def fields(self, initial):
        # Use synthetic names only. Never open a picker or enter a credential.
        source, output = b"qa-sample.txt", b"qa-copy.age"
        for y, value in ((439, source), (497, output)):
            self.click(600, y)
            self.owner.dispatch({"action": "text", "text": value})
        self.read_back(620, 439, source)
        self.appearance()
        self.read_back(620, 497, output)
        self.click(960, 360)
        self.observe("credential-menu", lambda r: _paint(r, 1030, 438, "101012"))
        self.click(950, 438)

        def auth(rows):
            return _area(rows, 857, 347, 130, 25)

        self.observe("file-recipient", lambda r: auth(r) != auth(initial)
                     and not _paint(r, 1030, 438, "101012"))
        self.read_back(620, 439, source)
        self.click(850, 780)
        self.observe("reset", lambda r: auth(r) == auth(initial)
                     and _area(r, 523, 429, 200, 82) == _area(initial, 523, 429, 200, 82))

    def refusal(self):
        # Both empty File forms must fail before the application can start work.
        self.click(1004, 780)
        self.observe("file-refusal", _warning)
        self.read_back(450, 338, b"Invalid arguments for encrypt. Run lurker encrypt --help.")
        self.click(830, 550)
        rows = self.observe("done", lambda r: _page(r, "file"))
        self.actions(rows, (("decrypt", 171),))
        self.click(1004, 780)
        self.observe("decrypt-refusal", _warning)
        self.key("escape")
        self.observe("escape", lambda r: _page(r, "file", row=171) and not _warning(r))

    def file(self):
        self.click(TABS["file"], 36)
        initial = self.observe("file", lambda r: _page(r, "file") and _paint(r, 350, 220, "321d21"))
        self.file_options()
        self.fields(initial)
        self.refusal()
        self.click(1040, 36)
        rows = self.observe("file-zoom", lambda r: _paint(r, 238, 120, "1d1d1f"))
        self.actions(rows, (("passphrase", 251), ("key-file", 289), ("key-pair", 327), ("metadata", 407),
                            ("recipients", 487), ("export", 525), ("set", 563), ("sign", 643),
                            ("verify", 681), ("benchmark", 761), ("check", 841)), scale=0.9)
        self.click(1090, 32)
        self.observe("reset-zoom", lambda r: _paint(r, 240, 35, "151517"))
        self.click(1122, 36)
        self.observe("larger", lambda r: _paint(r, 264, 35, "151517"))
        self.click(1078, 39)
        self.observe("normal-zoom", lambda r: _paint(r, 266, 125, "1d1d1f"))

    def run(self, system):
        self.vault(system)
        self.click(TABS["directory"], 36)
        rows = self.observe("directory", lambda r: _page(r, "directory", empty=system == "DragonFly"))
        if system != "DragonFly":
            self.actions(rows, (("mount-directory", 171), ("unmount-directory", 209)))
        self.file()
        self.click(TABS["shredder"], 36)
        rows = self.observe("shredder", lambda r: _page(r, "shredder") and _paint(r, 937, 780, "444347"))
        self.actions(rows, (("shred", 171),))
        self.observe("no-target", lambda r: _paint(r, 937, 780, "444347"))
        return self.images


def exercise_controls(owner, capture):
    """Require a live form, control changes and safe window images for S09."""
    system = platform.system()
    if system not in VAULT_ROWS:
        raise DesktopInputUnavailable("desktop-controls-platform")
    try:
        return _Controls(owner, capture).run(system)
    except (OSError, ValueError) as error:
        raise DesktopInputUnavailable("desktop-controls-observation") from error
