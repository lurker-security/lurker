import tempfile
import unittest
from pathlib import Path

from textual.app import App

from lurker_build.tui import themes


class TerminalPaletteTests(unittest.TestCase):
    def test_registered_palettes_and_preferences(self):
        app = App()
        themes.register(app)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        preference = root / "theme"
        self.assertEqual(themes.saved(preference), themes.DEFAULT)
        for name, palette in themes.PALETTES.items():
            theme = app.available_themes[name]
            self.assertEqual(theme.primary, palette["accent"])
            self.assertEqual(theme.background, palette["bg"])
            self.assertEqual(theme.dark, palette["dark"])
            themes.save(preference, name)
            self.assertEqual(themes.saved(preference), name)
        self.assertEqual(preference.stat().st_mode & 0o077, 0)
        preference.write_text("bad input")
        self.assertEqual(themes.saved(preference), themes.DEFAULT)
        reference = root / "reference"
        reference.symlink_to(preference)
        with self.assertRaises(ValueError):
            themes.save(reference, themes.DEFAULT)
        self.assertEqual(preference.read_text(), "bad input")
