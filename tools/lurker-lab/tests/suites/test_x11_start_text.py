import hashlib
from importlib.resources import files
import json
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.startup_text import compare_start_text
from lurker_lab.suites.x11_start_text import REFERENCE, observe_start_text


class X11StartTextTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / 'rendered-frame.ppm'
        reference = json.loads(files('lurker_lab').joinpath(REFERENCE).read_bytes())
        self.width, self.height = reference['width'], reference['height']
        self.header = f'P6\n{self.width} {self.height}\n255\n'.encode('ascii')
        self.lines = reference['lines']

    def draw(self, description=100, omit_heading=False):
        pixels = bytearray(b'\xff' * self.width * self.height * 3)
        for line in self.lines:
            heading = line['id'] == 'heading'
            if heading and omit_heading:
                continue
            shade = 0 if heading else description
            for y, row in enumerate(line['mask'], line['y']):
                for x, character in enumerate(row, line['x']):
                    if character == '#':
                        start = (y * self.width + x) * 3
                        pixels[start:start + 3] = bytes([shade]) * 3
        payload = self.header + pixels
        self.path.write_bytes(payload)
        return hashlib.sha256(payload).hexdigest()

    def test_both_expected_lines_match(self):
        actual = observe_start_text(self.path, self.draw())
        self.assertEqual(actual['shape_matches'], {'heading': True, 'description': True})
        self.assertTrue(actual['readable'])

    def test_missing_and_low_contrast_text_fail_independently(self):
        for options, expected in (({'omit_heading': True}, {'heading': False, 'description': True}),
                                  ({'description': 220}, {'heading': True, 'description': False})):
            with self.subTest(options=options):
                actual = observe_start_text(self.path, self.draw(**options))
                self.assertEqual(actual['shape_matches'], expected)
                self.assertFalse(actual['readable'])

    def test_different_frame_cannot_receive_credit(self):
        digest = self.draw()
        with self.path.open('r+b') as frame:
            frame.seek(-1, 2)
            frame.write(b'\x00')
        with self.assertRaisesRegex(ValueError, 'differs from the native window observation'):
            observe_start_text(self.path, digest)

    def test_missing_line_cannot_report_readability_for_an_empty_reference(self):
        digest = self.draw()
        reference = json.loads(files('lurker_lab').joinpath(REFERENCE).read_bytes())
        for lines in ([], [reference['lines'][0], reference['lines'][0]]):
            with self.subTest(lines=len(lines)), self.assertRaisesRegex(ValueError, 'requires both known lines'):
                compare_start_text(self.path, digest, REFERENCE, reference | {'lines': lines})
