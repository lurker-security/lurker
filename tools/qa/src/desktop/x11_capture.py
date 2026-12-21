"""Capture the verified S09 form on its private display before secret input."""

import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import zlib

from lurker_lab.common.records import sha256_file
from lurker_lab.common.validation import digest, fields, integer, text


WIDTH, HEIGHT = 1160, 820


def _chunk(name, data):
    return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))


def _png(rgb):
    """Use RGB bytes in row order. Set the PNG filter to zero. Omit metadata."""
    stride = WIDTH * 3
    if len(rgb) != stride * HEIGHT or rgb == rgb[:3] * (WIDTH * HEIGHT):
        raise ValueError("The desktop image is incomplete or blank")
    header = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0)
    rows = b"".join(b"\0" + rgb[i:i + stride] for i in range(0, len(rgb), stride))
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", header)
            + _chunk(b"IDAT", zlib.compress(rows)) + _chunk(b"IEND", b""))


def capture_window(observer, environment, window, directory):
    """Use the window from a fresh owner checkpoint. Keep raw pixels in memory."""
    fields(observer, "path sha256")
    fields(window, "found pid window visible width height completed")
    if (any(window[key] is not True for key in ("found", "visible", "completed"))
            or integer(window["pid"], 2) > 2147483647
            or not re.fullmatch(r"0x[1-9a-f][a-f0-9]{0,7}", text(window["window"]))
            or (integer(window["width"]), integer(window["height"])) != (WIDTH, HEIGHT)):
        raise ValueError("The desktop form does not match its checkpoint")
    root = Path(directory)
    authority = root / "Xauthority"
    display = text(environment.get("DISPLAY"))
    if (not root.is_absolute() or environment.get("XAUTHORITY") != str(authority)
            or not re.fullmatch(r":[0-9]{3}", display) or not 187 <= int(display[1:]) < 487):
        raise ValueError("Capture requires the private Xvfb display")
    for path, check in ((root, stat.S_ISDIR), (authority, stat.S_ISREG)):
        info = path.lstat()
        if not check(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("The X11 display directory or authority file is public")
    tool = text(observer["path"])
    if not Path(tool).is_absolute() or sha256_file(tool) != digest(observer["sha256"]):
        raise ValueError("The X11 observer changed")
    try:
        result = subprocess.run([tool, "capture-window", str(window["pid"]), window["window"]],
                                cwd=root, env={"DISPLAY": display, "XAUTHORITY": str(authority)},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=5)
    except subprocess.TimeoutExpired:
        raise ValueError("The X11 observer did not return the form in time") from None
    if result.returncode:
        raise ValueError("The X11 observer could not verify the form")
    return _png(result.stdout)
