"""Compare the two known startup lines without recognizing unknown text."""

import hashlib
from importlib.resources import files
import json
import os
import stat


REFERENCE = '_assets/x11-start-text.json'


def observe_start_text(path, expected_sha256):
    reference = json.loads(files('lurker_lab').joinpath(REFERENCE).read_bytes())
    width, height = reference['width'], reference['height']
    header = f'P6\n{width} {height}\n255\n'.encode('ascii')
    size = len(header) + width * height * 3
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as frame:
        info = os.fstat(frame.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size != size:
            raise ValueError('X11 startup text requires the original rendered frame')
        data = frame.read(size + 1)
    if len(data) != size or not data.startswith(header) or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError('X11 rendered frame differs from the native window observation')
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
    return {'frame_sha256': expected_sha256, 'reference': REFERENCE,
            'shape_matches': lines, 'readable': all(lines.values())}
