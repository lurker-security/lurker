#!/usr/bin/env python3
"""Generate the checked-in Lurker icons or verify them without an SVG renderer."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
SOURCE = "assets/branding/lurker.svg"
GENERATED = "assets/branding/generated"
MANIFEST = GENERATED + "/manifest.json"
SIZES = (16, 22, 24, 32, 48, 64, 96, 128, 256, 512, 1024)


def png(size):
    return f"{GENERATED}/lurker-{size}.png"


def read_file(name):
    path = ROOT / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing or linked desktop asset: {name}")
    return path.read_bytes()


def metadata(source, icons, renderer):
    if not isinstance(renderer, str) or not re.fullmatch(r"rsvg-convert version [0-9]+(?:\.[0-9]+)+", renderer):
        raise ValueError("invalid icon renderer identity")
    for size in SIZES:
        header = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + struct.pack(">IIBB", size, size, 8, 6)
        if not icons[size].startswith(header):
            raise ValueError(f"expected a {size}px RGBA PNG: {png(size)}")
    return {
        "schema": 1,
        "renderer": renderer,
        "source": SOURCE,
        "source_sha256": hashlib.sha256(source).hexdigest(),
        "icons": {png(size): hashlib.sha256(icons[size]).hexdigest() for size in SIZES},
    }


def verified_icons(read=read_file):
    """Use the same checks for a checkout, a pinned Git tree or a source archive."""
    source = read(SOURCE)
    icons = {n: read(png(n)) for n in SIZES}
    record = json.loads(read(MANIFEST))
    if not isinstance(record, dict) or record != metadata(source, icons, record.get("renderer")):
        raise ValueError("stale application icons, run tools/build/packaging/desktop_icons.py --generate")
    return {SOURCE: source, **{png(n): data for n, data in icons.items()}}


APP_ID = "io.lurker.desktop"
LAUNCHER = f"assets/desktop/{APP_ID}.desktop"


def unix_paths():
    paths = {
        LAUNCHER: f"share/applications/{APP_ID}.desktop",
        SOURCE: f"share/icons/hicolor/scalable/apps/{APP_ID}.svg",
    }
    for n in SIZES:
        directory = "512x512@2" if n == 1024 else f"{n}x{n}"
        paths[png(n)] = f"share/icons/hicolor/{directory}/apps/{APP_ID}.png"
    return paths


def install_unix(prefix, read=read_file):
    assets = verified_icons(read)
    assets[LAUNCHER] = read(LAUNCHER)
    for source, path in unix_paths().items():
        target = prefix / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(assets[source])
        target.chmod(0o644)


def macos_slots():
    for points in (16, 32, 128, 256, 512):
        for scale, suffix in ((1, ""), (2, "@2x")):
            yield f"icon_{points}x{points}{suffix}.png", points * scale


def build_icns(work, destination, run):
    assets = verified_icons()
    iconset = work / "Lurker.iconset"
    iconset.mkdir()
    for filename, pixels in macos_slots():
        (iconset / filename).write_bytes(assets[png(pixels)])
    run("iconutil", "-c", "icns", iconset, "-o", destination)
    # Decode the finished resource with Apple's reader before sealing the app.
    decoded = work / "verify.iconset"
    run("iconutil", "-c", "iconset", destination, "-o", decoded)
    for filename, pixels in macos_slots():
        with (decoded / filename).open("rb") as stream:
            header = stream.read(24)
        if header != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + struct.pack(">II", pixels, pixels):
            raise ValueError(f"incorrect ICNS representation: {filename}")


def render(check):
    version = subprocess.check_output(["rsvg-convert", "--version"], text=True).splitlines()[0]
    source = read_file(SOURCE)
    import os
    scratch = Path("/tmp/lurker")
    scratch.mkdir(mode=0o1700, exist_ok=True)
    if scratch.is_symlink() or scratch.stat().st_uid not in (0, os.geteuid()) or not scratch.stat().st_mode & 0o1000:
        raise ValueError("Unsafe temporary directory")
    with tempfile.TemporaryDirectory(prefix="lurker-icons-", dir=scratch) as tmp:
        icons = {}
        for size in SIZES:
            output = Path(tmp) / Path(png(size)).name
            subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), "-o", output],
                           input=source, check=True)
            icons[size] = output.read_bytes()
    outputs = {png(n): data for n, data in icons.items()}
    if not check:
        outputs[MANIFEST] = (json.dumps(metadata(source, icons, version), indent=2) + "\n").encode()
    folder = ROOT / GENERATED
    if folder.is_symlink():
        raise ValueError("generated icon directory is a symlink")
    if not check:
        folder.mkdir(exist_ok=True)
    for name, data in outputs.items():
        if check:
            if read_file(name) != data:
                raise ValueError(f"generated asset differs from the master: {name}")
        else:
            path = ROOT / name
            if path.is_symlink():
                raise ValueError(f"linked icon output: {name}")
            path.write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--generate", action="store_true", help="refresh the PNGs and manifest")
    mode.add_argument("--check", action="store_true", help="render again and compare every byte")
    args = parser.parse_args()
    if args.generate or args.check:
        render(args.check)
    verified_icons()
    print(f"Verified {len(SIZES)} application icons against {SOURCE}")
