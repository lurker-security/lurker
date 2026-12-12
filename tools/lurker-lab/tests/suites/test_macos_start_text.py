from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites import macos_start_text as capture


class MacStartupTextTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.window = {'pid': 50, 'window': 80, 'width': 300, 'height': 300}
        self.reference = {'points_width': 300, 'points_height': 300, 'width': 300, 'height': 300, 'scale': 1,
                          'dark_channel_max': 110, 'lines': [
                              {'id': 'heading', 'x': 1, 'y': 1, 'mask': ['#.']},
                              {'id': 'description', 'x': 1, 'y': 2, 'mask': ['.#']},
                          ]}
        self.references = {capture.geometry(self.reference): self.reference}
        self.receipt = {name: self.reference[name] for name in capture.GEOMETRY} | {'pid': 50, 'window': 80, 'schema': 1}

    def frame(self, *, readable=True):
        data = bytearray(b'\xff') * (300 * 300 * 3)
        for x, y in ((1, 1), (2, 2)) if readable else ((1, 1),):
            offset = (y * 300 + x) * 3
            data[offset:offset + 3] = b'\0' * 3
        path = self.root / 'startup-frame.ppm'
        path.write_bytes(b'P6\n300 300\n255\n' + data)
        self.receipt['sha256'] = sha256_file(path)

    def observe(self, receipt=None, *, exit_code=0):
        stdout = json_bytes(self.receipt if receipt is None else receipt) if exit_code == 0 else b''
        with patch.object(capture.subprocess, 'run', return_value=SimpleNamespace(returncode=exit_code, stdout=stdout, stderr=b'')):
            return capture.observe_start_text(self.root / 'window-capture', self.root, self.window, self.references)

    def test_fixed_masks_distinguish_missing_text(self):
        self.frame()
        self.assertEqual(self.observe()['status'], 'readable')
        self.frame(readable=False)
        result = self.observe()
        self.assertEqual(result['status'], 'unreadable')
        self.assertEqual(result['shape_matches'], {'heading': True, 'description': False})

    def test_wrong_window_frame_digest_and_screen_approval_fail_separately(self):
        self.frame()
        with self.assertRaisesRegex(ValueError, 'original owned window'):
            self.observe(self.receipt | {'window': 81})
        with self.assertRaisesRegex(ValueError, 'native window observation'):
            self.observe(self.receipt | {'sha256': '0' * 64})
        with self.assertRaisesRegex(PermissionError, 'screen-recording-approval'):
            self.observe(exit_code=2)

    def test_unreviewed_geometry_cannot_supply_a_readability_result(self):
        self.frame()
        self.references = {}
        self.assertEqual(self.observe()['status'], 'reference-unavailable')

    def test_compiled_probe_rejects_changed_executable(self):
        def compile_probe(args):
            binary = Path(args[-1])
            binary.write_bytes(b'native capture probe')
            binary.chmod(0o700)
            return {'status': 'completed', 'exit': 0, 'retained': False}

        build = self.root / 'window-capture'
        record = capture.build_capture_probe(build, compile_probe)
        binary = capture.approved_capture_probe(record, build)
        binary.write_bytes(b'replacement')
        with self.assertRaisesRegex(ValueError, 'original compile result'):
            capture.approved_capture_probe(record, build)
