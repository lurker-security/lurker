from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lurker_build.common.inventory import HOST_IDS
from lurker_build.common.packages import (SUFFIX, publish_manifest, read_release, release_path,
                                         target, validate_manifest)
from lurker_build.common.records import sha256_file


class Packages(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory()))
        self.build = "build-20261210T120000Z-" + "a" * 32
        self.root = release_path(self.base, self.build)
        self.records = {}
        for host in HOST_IDS:
            path = self.root / host / ("lurker" + SUFFIX[host])
            path.parent.mkdir(parents=True)
            path.write_bytes(host.encode())
            self.records[host] = target(host) | dict(path=str(path.relative_to(self.root)), bytes=len(host),
                sha256=sha256_file(path), version="1", product_commit="a" * 40)
        self.plan = {"operation": self.build}

    def test_original_release_per_host(self):
        previous = "build-20261209T120000Z-" + "b" * 32
        self.plan["reused"] = {"ubuntu": {"operation": previous}}
        publish_manifest(self.root, self.records, plan=self.plan)
        assignments, origins = read_release(self.root, HOST_IDS)
        self.assertEqual(assignments, self.records)
        self.assertEqual(origins["ubuntu"], previous)
        self.assertEqual(origins["debian"], self.build)

    def test_no_directory_discovery_or_checkpoint(self):
        for value in ("../x", "/tmp", "build-new", "latest"):
            with self.assertRaises(ValueError):
                release_path(self.base, value)
        with self.assertRaises(ValueError):
            read_release(self.root, HOST_IDS)
        publish_manifest(self.root, {})
        with self.assertRaises(ValueError):
            read_release(self.root, HOST_IDS)
        publish_manifest(self.root, {}, plan=self.plan)
        self.assertIn("problem", read_release(self.root, HOST_IDS)[0]["debian"])

    def test_bad_entry(self):
        item = self.records["debian"]
        for field, value in (("path", "debian/../bad"), ("path", "/bad"),
                             ("path", "ubuntu/lurker.deb"), ("bytes", True),
                             ("product_commit", "HEAD"), ("sha256", "abcd"), ("extra", 0)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_manifest({"schema": 1, "packages": {"debian": item | {field: value}}})

    def test_isolate_bad_targets(self):
        publish_manifest(self.root, self.records, plan=self.plan)
        (self.root / self.records["debian"]["path"]).write_bytes(b"x" * 6)
        path = self.root / "fedora/lurker.rpm"
        path.unlink()
        path.symlink_to(self.root / "opensuse/lurker.rpm")
        (self.root / "freebsd").rename(self.root / "other")
        (self.root / "freebsd").symlink_to(self.root / "other")
        (self.root / "macos/lurker.dmg").unlink()
        result, _ = read_release(self.root, HOST_IDS)
        self.assertEqual({k for k, v in result.items() if "problem" in v},
                         {"debian", "fedora", "freebsd", "macos"})
        with self.assertRaises(ValueError):
            publish_manifest(self.root, self.records, plan=self.plan)
