from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos import macos_desktop_forms as forms


def paint(image, x, y, width, height, color=b'\xf7\xf6\xf5'):
    for row in range(y, y + height):
        start = (row * 1160 + x) * 3
        image[start:start + width * 3] = color * width


def surface(tab=0, row=133, zoom=1):
    image = bytearray(b'\x15\x15\x17' * (1160 * 820))
    x = (477, 602, 726, 850)[tab]
    paint(image, round(580 + (x - 580) * zoom) - 29, round(20 * zoom), 58, 20, b'AAE')
    paint(image, 14, round((row - 18) * zoom), 170, round(36 * zoom), b'\x89\x1e\x29')
    paint(image, 318, 103, 28, 10)
    paint(image, 364 + 38 * tab + row // 10, 103, 10, 10)
    if tab != 3:
        paint(image, 910, 760, 200, 43, b'\xbd%1')
    return image


class MacFormsTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.ui = Mock()

    def test_wrong_tab_row_zoom_blank_and_repeated_heading_fail(self):
        first = surface()
        self.assertTrue(forms.selected(first, 0, 133))
        for tab, row, zoom in ((1, 133, 1), (0, 171, 1), (0, 133, 0.9)):
            self.assertFalse(forms.selected(first, tab, row, zoom))
        self.assertFalse(forms.selected(b'', 0, 133))
        self.assertFalse(forms.selected(first, 0, 133, previous=first))
        paint(first, 294, 94, 440, 52, b'\0\0\0')
        self.assertFalse(forms.selected(first, 0, 133))

    def test_no_input_after_a_missing_initial_view(self):
        driver = forms.MacDesktopForms(self.ui, lambda _: surface(tab=2), self.home)
        with patch.object(forms.time, 'monotonic', side_effect=[0, 0, 6]), patch.object(forms.time, 'sleep'):
            with self.assertRaisesRegex(ValueError, 'expected state'):
                driver.run()
        self.ui.click.assert_not_called()
        self.assertFalse(driver.completed)
        self.assertFalse(driver.images)

    def test_appearance_requires_private_saved_value(self):
        pref = self.home / '.config/lurker/appearance'
        pref.parent.mkdir(parents=True)
        pref.write_bytes(b'dark\n')
        pref.chmod(0o600)
        self.assertTrue(forms.appearance(self.home, 'dark'))
        self.assertFalse(forms.appearance(self.home, 'light'))
        pref.chmod(0o644)
        self.assertFalse(forms.appearance(self.home, 'dark'))

    def test_appearance_waits_for_the_published_file_and_rejects_a_link(self):
        path = self.home / '.config/lurker/appearance'
        path.parent.mkdir(parents=True)
        stage = path.with_name('temporary')
        stage.write_bytes(b'light\n')
        stage.chmod(0o600)
        self.assertFalse(forms.appearance(self.home, 'light'))
        path.symlink_to(stage)
        self.assertFalse(forms.appearance(self.home, 'light'))
        stage.replace(path)
        self.assertTrue(forms.appearance(self.home, 'light'))

    def test_all_forms_use_empty_inputs_and_only_approved_views_are_saved(self):
        # Each synthetic response describes one visible state after the previous input.
        def view(ui):
            self.assertIs(ui, self.ui)
            name = forms.STEPS[len(driver.completed)]
            if name.endswith('-form'):
                x, y = self.ui.click.call_args.args
                if y == 29:
                    self.tab = min(range(4), key=lambda n: abs((497, 597, 697, 796)[n] - x))
                    self.assertLess(abs(x - (497, 597, 697, 796)[self.tab]), 3)
                    row = 103 if self.tab >= 2 else 133
                else:
                    self.assertEqual(x, 60)
                    row = round(y / 0.8)
                    self.assertNotIn((self.tab, row), ((0, 365), (1, 289)))
                return bytes(surface(self.tab, row, 0.8))
            if name.startswith('zoom-'):
                zoom, row = {'zoom-out': (0.9, 103), 'zoom-minimum': (0.8, 103),
                             'zoom-in': (0.9, 293), 'zoom-reset': (1, 293)}[name]
                return bytes(surface(3, row, zoom))
            if name == 'directory-create':
                return bytes(surface(1))
            if name in {'shredder-scramble', 'empty-shredder-disabled'}:
                return bytes(surface(3, 103))
            image = surface(2, 103) if name.startswith(('file-', 'credential-')) else surface()
            if name in {'vault-light', 'vault-dark', 'system-selected', 'dark-selected'}:
                mode = {'vault-light': 'light', 'system-selected': 'system'}.get(name, 'dark')
                pref = self.home / '.config/lurker/appearance'
                pref.parent.mkdir(parents=True, exist_ok=True)
                pref.write_text(mode + '\n', encoding='ascii')
                pref.chmod(0o600)
                if mode == 'light':
                    paint(image, 260, 120, 10, 10)
            if name in {'appearance-menu', 'appearance-reopened'}:
                paint(image, 90, 86, 80, 24)
            if name == 'vault-advanced':
                paint(image, 318, 575, 112, 12)
            if name == 'override-on':
                paint(image, 490, 620, 18, 18, b'\x89\x1e\x29')
            if name in {'filesystem-menu', 'filesystem-reopened'}:
                self.assertEqual(self.ui.click.call_args.args, (1060, 583))
                paint(image, 505, 386, 33, 10)
                paint(image, 505, 424, 37, 10)
            if name == 'exfat-selected':
                self.assertEqual(self.ui.click.call_args.args, (800, 429))
                paint(image, 505, 579, 37, 10)
            if name == 'apfs-default':
                self.assertEqual(self.ui.click.call_args.args, (800, 391))
            if name.startswith(('show-', 'hide-')):
                y = 412 if name.endswith('-new') else 470
                self.assertEqual(self.ui.click.call_args.args, (1068, y))
                if name.startswith('show-'):
                    paint(image, 1064, y - 2, 8, 5)
            if name == 'size-edited':
                paint(image, 507, 348, 61, 16)
            if name in {'empty-source-refused', 'empty-source-repeated'}:
                paint(image, 12, 106, 170, 58, b'\0\0\0')
                paint(image, 280, 245, 90, 10, b'\xffyk')
            if name == 'method-menu':
                paint(image, 930, 248, 90, 15)
            if name == 'veracrypt-selected':
                paint(image, 875, 205, 22, 16)
            if name == 'credential-menu':
                paint(image, 930, 401, 67, 10)
            if name == 'file-recipient':
                paint(image, 870, 359, 58, 11)
                paint(image, 335, 568, 34, 19)
            return bytes(image)

        driver = forms.MacDesktopForms(self.ui, view, self.home)
        driver.run()
        self.assertEqual(tuple(driver.completed), forms.STEPS)
        self.assertEqual(len({s for s in driver.completed if s.endswith('-form')}), 32)
        self.assertEqual(tuple(driver.images), forms.SCREENSHOTS)
        self.assertTrue(all(data.startswith(b'\x89PNG') for data in driver.images.values()))
        self.ui.field.assert_called_once_with(355, '512MiB')
        self.assertEqual(self.ui.click.call_count, 68)
        self.ui.dismiss.assert_called_once_with()
        self.ui.submit.assert_not_called()
        self.assertEqual(self.ui.click.call_args.args, (1090, 32))
