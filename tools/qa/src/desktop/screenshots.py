"""Use one bounded RGB PNG format for the owned application window."""

import hashlib
import struct
import zlib

from ..schema import slug


WIDTH, HEIGHT = 1160, 820
STRIDE = 1 + WIDTH * 3
PNG = b"\x89PNG\r\n\x1a\n"
HEADER = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0)


def encode_png(rgb):
    """Write only the three required chunks. Omit native metadata."""
    def chunk(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))

    row = WIDTH * 3
    if len(rgb) != row * HEIGHT:
        raise ValueError("Unexpected desktop image size")
    scanlines = b"".join(b"\0" + rgb[i:i + row] for i in range(0, len(rgb), row))
    return PNG + chunk(b"IHDR", HEADER) + chunk(b"IDAT", zlib.compress(scanlines)) + chunk(b"IEND", b"")


def read_rows(png):
    """Read only the fixed 1160 by 820 RGB image from the window observer."""
    invalid = ValueError("Invalid desktop image")
    if type(png) is not bytes or len(png) > 4 * 1024**2 or not png.startswith(PNG):
        raise invalid
    offset = 8
    for tag in (b"IHDR", b"IDAT", b"IEND"):
        count = int.from_bytes(png[offset:offset + 4], "big")
        end = offset + 8 + count
        if (end + 4 > len(png) or png[offset + 4:offset + 8] != tag
                or zlib.crc32(png[offset + 4:end]) != int.from_bytes(png[end:end + 4], "big")):
            raise invalid
        value = png[offset + 8:end]
        if tag == b"IHDR" and value != HEADER:
            raise invalid
        if tag == b"IDAT":
            decoder = zlib.decompressobj()
            try:
                rows = decoder.decompress(value, HEIGHT * STRIDE + 1)
            except zlib.error:
                raise invalid from None
            if not decoder.eof or decoder.unused_data or len(rows) != HEIGHT * STRIDE or any(rows[::STRIDE]):
                raise invalid
        offset = end + 4
    if value or offset != len(png):
        raise invalid
    return rows


def check_image(data):
    rows = read_rows(data)
    if rows == (b"\0" + rows[1:4] * WIDTH) * HEIGHT:
        raise ValueError("Blank desktop image")


def image_names(recipe):
    if recipe.get("id") not in {"S09", "S10"}:
        return {}
    prefix = hashlib.sha256(recipe["key"].encode()).hexdigest()
    return {name: f"screenshots/{prefix}-{slug(name)}.png" for name in recipe["parameters"]["screenshots"]}


def check_images(recipe, receipt, bundle):
    expected = set(image_names(recipe).values())
    observed = {path for path in receipt["evidence"] if path.startswith("screenshots/") or path.endswith(".png")}
    if not observed <= expected or (receipt["status"] == "PASS" and observed != expected):
        raise ValueError("The image list differs from the case")
    for path in observed:
        check_image(bundle.read(path))
