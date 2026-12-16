from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.storage import reader_seeds
from lurker_lab.suites.fixtures import add_reader_bundle, pilot_fixtures
from lurker_lab.suites.cli import main


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ReaderSeedTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.seed = b"sealed test volume"
        self.lock = json_bytes({"seeds": {"ext4": {"bytes": len(self.seed), "sha256": digest(self.seed)}}})
        self.bundle = self.root / "seeds.tar.gz"
        self.cache = self.root / "cache"

    def seal(self, seed_name, seed):
        with tarfile.open(self.bundle, "w:gz") as archive:
            for name, data in (("reader-seeds.json", self.lock), (seed_name, seed)):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        data = self.bundle.read_bytes()
        return patch.multiple(reader_seeds, BUNDLE_BYTES=len(data), BUNDLE_SHA256=digest(data),
                              seed_lock=lambda: self.lock)

    def test_bundled_images_match_the_lock_without_a_cache_or_network(self):
        with patch("socket.socket.connect", side_effect=AssertionError("network access")):
            lock, files = pilot_fixtures()
            add_reader_bundle(lock, files, self.cache)
            entry = lock["reader_seeds"]
            self.assertTrue(entry["available"])
            self.assertFalse(self.cache.exists())
            images = reader_seeds.verify_reader_bundle(files[entry["path"]])
            self.assertEqual(set(images), {"apfs", "ext4", "xfs"})

    def test_corrupt_explicit_cache_is_not_silently_replaced(self):
        self.cache.mkdir()
        (self.cache / reader_seeds.BUNDLE_NAME).write_bytes(b"wrong")
        lock, files = pilot_fixtures()
        add_reader_bundle(lock, files, self.cache)
        self.assertFalse(lock["reader_seeds"]["available"])

    def test_console_preparation_validates_and_reuses_the_cache_without_ssh(self):
        site = SimpleNamespace(fixture_cache=self.cache, roots={"fixture_cache": self.cache})
        destination = self.cache / reader_seeds.BUNDLE_NAME
        with self.seal("ext4.img", self.seed), patch("lurker_lab.suites.cli.load_site", return_value=site), \
             patch("subprocess.Popen", side_effect=AssertionError("seed preparation reached a subprocess")), \
             redirect_stdout(io.StringIO()) as output:
            argv = ["prepare-reader-seeds", "--config", "site.toml", "--bundle", str(self.bundle)]
            self.assertEqual(main(argv), 0)
            self.assertEqual(destination.read_bytes(), self.bundle.read_bytes())
            with patch.object(reader_seeds, "atomic_bytes", side_effect=AssertionError("cache was rewritten")):
                self.assertEqual(main(argv), 0)
            self.assertIn(digest(self.seed), output.getvalue())
            destination.write_bytes(b"collision")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(argv), 64)
            self.assertEqual(destination.read_bytes(), b"collision")

    def test_bad_inner_images_are_rejected_before_cache_publication(self):
        for name, seed, diagnostic in (("../ext4.img", self.seed, "member inventory"),
                                       ("ext4.img", b"x" * len(self.seed), "locked digest")):
            with self.subTest(name=name), self.seal(name, seed):
                with self.assertRaisesRegex(ValueError, diagnostic):
                    reader_seeds.prepare_reader_seeds(self.bundle, self.cache)
                self.assertFalse(self.cache.exists())

    def test_same_size_corruption_is_rejected_before_the_archive_parser(self):
        with self.seal("ext4.img", self.seed):
            data = self.bundle.read_bytes()
            self.bundle.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            with patch.object(tarfile, "open", side_effect=AssertionError("invalid bundle reached the parser")):
                with self.assertRaisesRegex(ValueError, "sealed digest"):
                    reader_seeds.prepare_reader_seeds(self.bundle, self.cache)
            self.assertFalse(self.cache.exists())
