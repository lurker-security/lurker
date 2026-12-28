"""Match the frozen QA references against the checked-in desktop artwork."""

import hashlib
from pathlib import Path
import unittest

from lurker_lab.common.recipes.linux_assets import ASSETS
from lurker_lab.common.recipes.desktop_assets import DESKTOP_ASSETS, ENTRY, EXPORTS, MANIFEST, MASTER
from lurker_lab.suites.packages.desktop_assets import desktop_digests, icon_digests
from lurker_lab.suites.packages.installed_files import observe_files


def artwork():
    root = Path(__file__).resolve().parents[4]
    return {path: (root / name).read_bytes() for name, path in DESKTOP_ASSETS.items()}


class DesktopAssetTests(unittest.TestCase):
    def test_frozen_desktop_references_cover_every_installed_file(self):
        root = Path(__file__).resolve().parents[4]
        actual = {path: hashlib.sha256((root / name).read_bytes()).hexdigest() for name, path in ASSETS.items()}
        self.assertEqual(set(ASSETS), {ENTRY, MASTER, *EXPORTS.values()})
        self.assertEqual(icon_digests()[MANIFEST], hashlib.sha256((root / MANIFEST).read_bytes()).hexdigest())
        self.assertEqual(actual, desktop_digests("usr/"))
        entry = (root / "assets/desktop/io.lurker.desktop.desktop").read_text().splitlines()
        for line in ("Exec=lurker-desktop", "Icon=io.lurker.desktop", "StartupWMClass=io.lurker.desktop"):
            self.assertIn(line, entry)

    def test_shared_theme_never_authorizes_an_unrelated_icon(self):
        path = "usr/share/icons/hicolor/48x48/apps/other.png"
        with self.assertRaisesRegex(ValueError, "unrelated"):
            observe_files({path: {"sha256": "b" * 64, "executable": False}})

    def test_isolated_bsd_checks_include_the_original_controls_and_desktop_paths(self):
        from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS
        from lurker_lab.suites.netbsd import netbsd_program
        from lurker_lab.suites.openbsd import openbsd_program
        from lurker_lab.suites.packages import pkg_program

        for program in (netbsd_program, openbsd_program, pkg_program):
            with self.subTest(program=program.__name__):
                scope = {}
                exec(program.AUDITOR_SOURCE, scope)
                self.assertEqual(scope["PREFIX"], program.PREFIX)
                self.assertEqual(set(scope["DESKTOP_PATHS"]), DESKTOP_PATHS)
                paths = {"/" + program.PREFIX + name for name in DESKTOP_PATHS}
                self.assertTrue(paths <= set(scope["CONFLICTS"]))
                if program is not pkg_program:
                    self.assertEqual(scope["CONTROLS"], program.CONTROLS)
