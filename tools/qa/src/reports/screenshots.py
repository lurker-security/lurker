"""Check PNG evidence in previously sealed report packages."""

import struct
import zlib


WIDTH, HEIGHT = 1160, 820
STRIDE = 1 + WIDTH * 3
PNG = b"\x89PNG\r\n\x1a\n"
HEADER = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0)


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
