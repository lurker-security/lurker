"""Verify known startup text in a native RGB frame against fixed pixel masks."""

import hashlib
import os
import stat


def validate_reference(reference):
    width, height = reference["width"], reference["height"]
    if any(type(size) is not int or not 300 <= size <= 4096 for size in (width, height)):
        raise ValueError("invalid startup reference dimensions")
    limit = reference["dark_channel_max"]
    if type(limit) is not int or not 0 <= limit < 255:
        raise ValueError("invalid startup reference contrast threshold")
    lines = reference["lines"]
    if not isinstance(lines, list) or len(lines) != 2 or {line["id"] for line in lines} != {"heading", "description"}:
        raise ValueError("startup reference requires both known lines")
    for line in lines:
        mask = line["mask"]
        if not isinstance(mask, list) or not mask or any(not isinstance(row, str) or not row for row in mask):
            raise ValueError("invalid startup reference mask")
        width_of_line = len(mask[0])
        if any(len(row) != width_of_line or set(row) - {"#", "."} for row in mask):
            raise ValueError("invalid startup reference mask")
        if not any("#" in row for row in mask) or not any("." in row for row in mask):
            raise ValueError("startup reference has no text or background")
        x, y = line["x"], line["y"]
        if (type(x) is not int or type(y) is not int or x < 0 or y < 0
                or x + width_of_line > width or y + len(mask) > height):
            raise ValueError("startup reference mask lies outside the frame")


def compare_start_text(path, expected_sha256, reference_name, reference):
    validate_reference(reference)
    width, height = reference['width'], reference['height']
    header = f'P6\n{width} {height}\n255\n'.encode('ascii')
    size = len(header) + width * height * 3
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as frame:
        info = os.fstat(frame.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size != size:
            raise ValueError('startup text requires the original rendered frame')
        data = frame.read(size + 1)
    if len(data) != size or not data.startswith(header) or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError('rendered frame differs from the native window observation')
    pixels = memoryview(data)[len(header):]
    limit = reference['dark_channel_max']
    lines = {}
    for line in reference['lines']:
        expected = line['mask']
        row_width = len(expected[0])
        observed = []
        for y in range(line['y'], line['y'] + len(expected)):
            first = (y * width + line['x']) * 3
            observed.append(''.join('#' if max(pixels[i:i + 3]) <= limit else '.'
                                    for i in range(first, first + row_width * 3, 3)))
        lines[line['id']] = observed == expected
    return {'frame_sha256': expected_sha256, 'reference': reference_name,
            'shape_matches': lines, 'readable': all(lines.values())}
