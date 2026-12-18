"""Exercise the real pre-generated artwork without installing a renderer."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
import desktop_icons as icons


class DesktopIcons(unittest.TestCase):
    def test_complete_icon_family(self):
        sizes = (16, 22, 24, 32, 48, 64, 96, 128, 256, 512, 1024)
        self.assertEqual(set(icons.verified_icons()), {icons.SOURCE, *(icons.png(n) for n in sizes)})

    def test_stale_source_manifest_or_export_is_rejected(self):
        for name, data in ((icons.SOURCE, b"other"), (icons.MANIFEST, b"{}"),
                           (icons.png(22), icons.read_file(icons.png(24))),
                           (icons.png(512), icons.read_file(icons.png(512)) + b"extra")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                icons.verified_icons(lambda path: data if path == name else icons.read_file(path))
