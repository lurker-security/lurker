from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites import macos_storage_controls as ui


WHITE = (255, 255, 255)
GRAY = (230, 230, 230)
RED = (221, 33, 22)
GREEN = (22, 145, 30)


class MacStorageControlsTest(unittest.TestCase):
    def setUp(self):
        self.owner = Mock(window={'width': 1340, 'height': 888})
        self.owner.target.return_value = {'pid': 99, 'window': 41}
        self.controls = ui.MacStorageControls(self.owner, {}, None, 'desktop')

    def test_native_measurement_refuses_wrong_dimensions_or_changed_window(self):
        result = SimpleNamespace(returncode=0, stderr=b'', stdout=b'P6\n6 6\n255\n' + bytes(WHITE) * 36)
        with patch.object(ui, 'approved_capture_probe', return_value='/probe'), \
             patch.object(ui.subprocess, 'run', return_value=result) as run:
            self.assertEqual(self.controls.sample('palette', 6, 6).white, 36)
            self.assertEqual(run.call_args.args[0], ['/probe', '99', '41', '--control', 'palette'])
            with self.assertRaises(ValueError):
                self.controls.sample('palette', 6, 7)
            self.owner.target.side_effect = [{'pid': 99, 'window': 41}, {'pid': 99, 'window': 42}]
            with self.assertRaises(ValueError):
                self.controls.sample('palette', 6, 6)

    def test_create_requires_the_four_borders_and_the_matching_indicator(self):
        layout = [WHITE] * 2200
        for center in (300, 375, 649, 720):
            for border in (center - 17, center + 16):
                start = (border - 220) * 4
                layout[start:start+4] = [GRAY] * 4
        samples = {'layout': layout, 'palette': [WHITE] * 36, 'create': [GRAY] * 96, 'confirm': [WHITE] * (54 * 52)}
        self.controls.pixels = lambda name, w, h: samples[name]
        self.assertEqual(self.controls.locate_create(), [300, 375, 649, 720])
        self.assertEqual(self.controls.create(), 'empty-disabled')
        samples['create'] = [RED] * 96
        self.assertIsNone(self.controls.create())
        samples['confirm'][1350:1360] = [GREEN] * 10
        self.assertEqual(self.controls.create(), 'matches-enabled')
        samples['confirm'][1360] = RED
        self.assertIsNone(self.controls.create())
        with self.assertRaises(ValueError):
            ui.create_rows([WHITE] * 2200)

    def test_manage_refuses_multiple_rows_and_read_only_badge(self):
        samples = {'palette': [WHITE] * 36, 'manage': [RED] * 30, 'icon': [WHITE] * 60 + [GRAY] * 156,
                   'badge': [WHITE] * 64, 'lock': [WHITE] * 96, 'second': [WHITE] * 216,
                   'background': [WHITE] * 96, 'unlock': [GRAY] * 96}
        self.controls.pixels = lambda name, w, h: samples[name]
        self.assertEqual(self.controls.manage(), 'empty-disabled')
        samples['unlock'] = [RED] * 96
        self.assertEqual(self.controls.manage(), 'empty-enabled')
        del samples['unlock']
        samples['icon'] = [RED] * 216
        self.assertIsNone(self.controls.manage())
        samples['badge'] = [GREEN] * 64
        self.assertEqual(self.controls.manage(), 'one-rw-collapsed')
        samples['lock'] = [RED] * 96
        self.assertEqual(self.controls.manage(), 'one-rw-expanded')
        samples['second'] = [RED] * 216
        self.assertIsNone(self.controls.manage())

    def test_unfocused_secret_is_withheld_and_title_bar_offsets_the_click(self):
        self.controls.pixels = Mock(return_value=[WHITE] * 8250)
        with patch.object(ui, 'sha256_file', return_value='desktop'), self.assertRaisesRegex(ValueError, 'focus'):
            self.controls.field(600, 633, 'private')
        self.owner.click.assert_called_once_with(600, 661)
        self.owner.text.assert_not_called()
