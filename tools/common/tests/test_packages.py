from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import SUFFIX, freeze_packages, publish_manifest, validate_manifest


class Packages(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "packages"
        for host in HOST_IDS:
            folder = self.root / host
            folder.mkdir(parents=True)
            (folder / ("lurker" + SUFFIX[host])).write_bytes(host.encode())

    def test_move_and_verify(self):
        direct = freeze_packages(self.root, self.base / "first")
        self.assertEqual(set(direct), set(HOST_IDS))
        for host, item in direct.items():
            self.assertIsNone(item["product_commit"])
            self.assertEqual((self.base / "first" / item["path"]).read_bytes(), host.encode())
            item.update(version="0.1.0", product_commit="a" * 40)
        publish_manifest(self.root, direct)
        moved = self.root.rename(self.base / "other")
        self.assertEqual(freeze_packages(moved, self.base / "second"), direct)
        (moved / direct["ubuntu"]["path"]).write_bytes(b"x" * 6)
        result = freeze_packages(moved, self.base / "third")
        self.assertIn("SHA-256", result["ubuntu"]["problem"])
        self.assertFalse((self.base / "third" / direct["ubuntu"]["path"]).exists())
        self.assertEqual(result["debian"], direct["debian"])
        with self.assertRaises(ValueError):
            publish_manifest(moved, direct)

    def test_no_fallback(self):
        publish_manifest(self.root, {})
        self.assertIn("problem", freeze_packages(self.root, self.base / "first")["debian"])
        (self.root / "manifest.json").write_text('{"schema":1,"packages":{},"packages":{}}')
        with self.assertRaises(ValueError):
            freeze_packages(self.root, self.base / "second")
        self.assertFalse((self.base / "second").exists())

    def test_bad_entry(self):
        item = freeze_packages(self.root, self.base / "first")["debian"]
        item.update(version="1")
        for field, value in (("path", "debian/../bad"), ("path", "/bad"),
                             ("path", "ubuntu/lurker.deb"), ("bytes", True),
                             ("product_commit", "HEAD"), ("sha256", "abcd"), ("extra", 0)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_manifest({"schema": 1, "packages": {"debian": item | {field: value}}})

    def test_isolate_bad_targets(self):
        (self.root / "debian/second.deb").write_bytes(b"x")
        path = self.root / "fedora/lurker.rpm"
        path.unlink()
        path.symlink_to(self.root / "opensuse/lurker.rpm")
        (self.root / "freebsd").rename(self.root / "other")
        (self.root / "freebsd").symlink_to(self.root / "other")
        (self.root / "macos/lurker.dmg").unlink()
        result = freeze_packages(self.root, self.base / "first")
        self.assertEqual({k for k, v in result.items() if "problem" in v},
                         {"debian", "fedora", "freebsd", "macos"})
