from contextlib import nullcontext
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
import zlib

from lurker_lab.suites.macos import macos_window_capture as capture


class MacWindowCaptureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.env = {'TMPDIR': str(self.root)}
        self.ui = Mock()
        self.owner = self.ui.owner
        self.owner.child.pid = 32
        self.owner.server.owned.side_effect = nullcontext
        self.window = {'pid': 32, 'window': 123, 'width': 1160, 'height': 848, 'x': -400, 'y': 0}
        self.owner.target.return_value = self.window
        with patch.object(capture.ct, 'CDLL'):
            self.capture = capture.MacWindowCapture(self.env)
        self.capture.approved.return_value = True
        self.run = self.enterContext(patch.object(capture.subprocess, 'run', side_effect=self.native))
        self.data = capture.PNG + b'\0\0\0\rIHDR' + struct.pack('>II', 2320, 1696) + b'ignored metadata'

    def native(self, argv, **options):
        Path(argv[-1]).write_bytes(self.data)
        return Mock(returncode=0)

    def test_only_the_identified_window_can_reach_the_decoder(self):
        self.capture.pixels = Mock(return_value=b'pixels')
        self.assertEqual(self.capture(self.ui), b'pixels')
        self.ui.verify.assert_called_once_with()
        self.assertEqual(self.owner.delivery.confirm.call_count, 2)
        self.assertEqual(self.run.call_args.args[0][:-1],
                         ['/usr/sbin/screencapture', '-x', '-o', '-l123', '-t', 'png'])
        self.assertEqual(self.run.call_args.kwargs['env'], self.env)
        self.capture.pixels.assert_called_once_with(self.owner.server, self.data, 848)
        self.assertFalse(list(self.root.iterdir()))

    def test_capture_requires_access_and_a_valid_id_and_size(self):
        self.capture.approved.return_value = False
        with self.assertRaises(PermissionError):
            self.capture(self.ui)
        self.capture.approved.return_value = True
        for change in ({'window': 0}, {'window': True}, {'window': 2**32}, {'pid': 33}, {'width': 1200}, {'height': 800}):
            self.owner.target.return_value = self.window | change
            with self.assertRaises(ValueError):
                self.capture(self.ui)
        self.run.assert_not_called()

    def test_changed_window_intervening_input_and_lost_access_discard_the_image(self):
        self.capture.pixels = Mock()
        self.owner.target.side_effect = [self.window, self.window | {'x': 42}]
        with self.assertRaises(ValueError):
            self.capture(self.ui)
        self.owner.target.side_effect = None
        self.owner.delivery.confirm.side_effect = [None, ValueError('foreign input')]
        with self.assertRaises(ValueError):
            self.capture(self.ui)
        self.owner.delivery.confirm.side_effect = None
        self.capture.approved.side_effect = [True, False]
        with self.assertRaises(PermissionError):
            self.capture(self.ui)
        self.capture.pixels.assert_not_called()
        self.assertFalse(list(self.root.iterdir()))

    def test_wrong_size_bad_header_and_links_are_rejected(self):
        path = self.root / 'frame.png'
        path.write_bytes(self.data)
        with self.assertRaises(ValueError):
            capture.read_capture(path, 840)
        link = self.root / 'link.png'
        link.symlink_to(path)
        with self.assertRaises(OSError):
            capture.read_capture(link, 848)
        path.write_bytes(b'x' * 40)
        with self.assertRaises(ValueError):
            capture.read_capture(path, 848)

    def test_failed_capture_with_access_is_an_error(self):
        self.run.side_effect = None
        self.run.return_value = Mock(returncode=1)
        self.capture.pixels = Mock()
        with self.assertRaisesRegex(ValueError, 'capture failed'):
            self.capture(self.ui)
        self.capture.pixels.assert_not_called()
        self.assertFalse(list(self.root.iterdir()))

    def test_report_has_only_the_client_rgb_scanlines_and_mandatory_chunks(self):
        def fake_draw(context, rect, image):
            self.assertEqual((rect.width, rect.height), (1160, 848))
            buffer = self.capture.context.call_args.args[0]
            buffer.raw = b'HEAD' * (1160 * 28) + b'RGB\xff' * (1160 * 820)

        self.capture.draw.side_effect = fake_draw
        png = capture.encode_png(self.capture(self.ui))
        self.assertEqual(png[:8], capture.PNG)
        chunks = []
        pos = 8
        while pos < len(png):
            size, name = struct.unpack_from('>I4s', png, pos)
            payload = png[pos + 8:pos + 8 + size]
            self.assertEqual(zlib.crc32(name + payload), struct.unpack_from('>I', png, pos + 8 + size)[0])
            chunks.append((name, payload))
            pos += size + 12
        self.assertEqual([name for name, _ in chunks], [b'IHDR', b'IDAT', b'IEND'])
        self.assertEqual(struct.unpack('>IIBBBBB', chunks[0][1]), (1160, 820, 8, 2, 0, 0, 0))
        self.assertEqual(zlib.decompress(chunks[1][1]), (b'\0' + b'RGB' * 1160) * 820)
        with self.assertRaises(ValueError):
            capture.encode_png(b'wrong size')
