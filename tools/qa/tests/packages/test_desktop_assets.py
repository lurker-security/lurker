"""Match the frozen QA references against the checked-in desktop artwork."""

import hashlib
from pathlib import Path
import unittest

from lurker_lab.common.recipes.linux_assets import ASSETS
from lurker_lab.suites.packages.desktop_assets import desktop_digests
from lurker_lab.suites.packages.installed_files import observe_files


class DesktopAssetTests(unittest.TestCase):
    def test_frozen_desktop_references_cover_every_installed_file(self):
        root = Path(__file__).resolve().parents[4]
        actual = {path: hashlib.sha256((root / name).read_bytes()).hexdigest() for name, path in ASSETS.items()}
        self.assertEqual(len(actual), 13)
        self.assertEqual(actual, desktop_digests("usr/"))
        entry = (root / "assets/desktop/io.lurker.desktop.desktop").read_text().splitlines()
        for line in ("Exec=lurker-desktop", "Icon=io.lurker.desktop", "StartupWMClass=io.lurker.desktop"):
            self.assertIn(line, entry)

    def test_shared_theme_never_authorizes_an_unrelated_icon(self):
        path = "usr/share/icons/hicolor/48x48/apps/other.png"
        with self.assertRaisesRegex(ValueError, "unrelated"):
            observe_files({path: {"sha256": "b" * 64, "executable": False}})
