import gzip
from types import SimpleNamespace
import unittest

from lurker_lab.suites.portable_gentoo import _entries, _repository
import test_gentoo_package as fixtures


class PortableGentooArchive(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.GentooBundleControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.host = SimpleNamespace(uid=1300, arch="x86_64", distribution="gentoo")

    def inspect(self, path):
        def read_payload(stream, identity, gid):
            members = {}
            for _, _, content in _entries(stream, identity.uid, members, gid):
                if content:
                    content.read()
            return sorted(members), fixtures.COMMIT, "2.39"

        with path.open("rb") as stream:
            return _repository(stream, self.host, read_payload)

    def test_nested_distfile_and_exact_recipe(self):
        result = self.inspect(self.fixture.bundle())
        self.assertEqual(result["version"], "0.1.0")
        self.assertIn("lurker-install/usr/bin/lurker", result["files"])
        self.assertEqual(result["native"]["source_commit"], fixtures.COMMIT)

    def test_changed_controls_rejected(self):
        for name in ("repository/app-crypt/lurker/lurker-0.1.0.ebuild", "repository/app-crypt/lurker/Manifest"):
            def change(entries):
                entries[name] = self.fixture.member(name, entries[name][1] + b"pkg_postinst() { exit 1; }\n")

            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "recipe"):
                self.inspect(self.fixture.bundle(outer_change=change))

    def test_both_archive_layers_require_valid_end_records_and_crc(self):
        package = self.fixture.bundle()
        raw = package.read_bytes()

        def damage(entries):
            name = next(name for name in entries if name.endswith(".tar.gz"))
            entries[name] = self.fixture.member(name, entries[name][1][:-1])

        with self.assertRaisesRegex(ValueError, "Damaged"):
            self.inspect(self.fixture.bundle(outer_change=damage))
        for data in (raw[:-1], raw + gzip.compress(b"hidden"), raw + b"junk"):
            package.write_bytes(data)
            with self.assertRaises(ValueError):
                self.inspect(package)
