"""Exercise the real pre-generated artwork without installing a renderer."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/packaging"))
import desktop_icons as icons


class DesktopIcons(unittest.TestCase):
    def test_complete_icon_family(self):
        sizes = (16, 22, 24, 32, 48, 64, 96, 128, 256, 512, 1024)
        self.assertEqual(set(icons.verified_icons()), {icons.SOURCE, *(icons.png(n) for n in sizes)})

    def test_renderer_version_records_generation_without_constraining_the_host(self):
        manifest = json.loads(icons.read_file(icons.MANIFEST))
        manifest["renderer"] = "rsvg-convert version 9.9"
        icons.verified_icons(lambda path: json.dumps(manifest) if path == icons.MANIFEST else icons.read_file(path))
        manifest["renderer"] = "other"
        with self.assertRaisesRegex(ValueError, "renderer"):
            icons.verified_icons(lambda path: json.dumps(manifest) if path == icons.MANIFEST else icons.read_file(path))

    def test_stale_source_manifest_or_export_is_rejected(self):
        for name, data in ((icons.SOURCE, b"other"), (icons.MANIFEST, b"{}"),
                           (icons.png(22), icons.read_file(icons.png(24))),
                           (icons.png(512), icons.read_file(icons.png(512)) + b"extra")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                icons.verified_icons(lambda path: data if path == name else icons.read_file(path))

    def test_apple_slots_use_the_approved_exports_and_require_a_complete_decode(self):
        import shutil
        import tempfile
        expected = {"icon_16x16.png": 16, "icon_16x16@2x.png": 32,
                    "icon_32x32.png": 32, "icon_32x32@2x.png": 64,
                    "icon_128x128.png": 128, "icon_128x128@2x.png": 256,
                    "icon_256x256.png": 256, "icon_256x256@2x.png": 512,
                    "icon_512x512.png": 512, "icon_512x512@2x.png": 1024}
        for broken in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                target = work / "Lurker.icns"

                def iconutil(tool, flag, kind, source, output, dest):
                    self.assertEqual((tool, flag, output), ("iconutil", "-c", "-o"))
                    if kind == "icns":
                        self.assertEqual(dest, target)
                        self.assertEqual({p.name for p in source.iterdir()}, expected.keys())
                        for name, n in expected.items():
                            self.assertEqual((source / name).read_bytes(), icons.read_file(icons.png(n)))
                    else:
                        self.assertEqual((kind, source), ("iconset", target))
                        shutil.copytree(work / "Lurker.iconset", dest)
                        if broken:
                            (dest / "icon_512x512@2x.png").write_bytes(icons.read_file(icons.png(512)))

                if broken:
                    with self.assertRaisesRegex(ValueError, "incorrect ICNS"):
                        icons.build_icns(work, target, iconutil)
                else:
                    icons.build_icns(work, target, iconutil)
