import gzip
import hashlib
import json
import struct
import tarfile
from types import SimpleNamespace
import unittest

from packages import test_linux_luks as luks
from unittest.mock import patch

from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.packages import portable_gentoo as reader
from packages.test_elf_libraries import elf_fixture
from lurker_lab.suites.packages.portable_gentoo import _dependencies, _entries, _repository
from packages import test_gentoo_package as fixtures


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


class PortableGentooDependencies(unittest.TestCase):
    def setUp(self):
        self.library = dict(name="libc.so.6", path="/usr/lib64/libc.so.6", sha256="a" * 64,
                            bundled=False, required_versions=["GLIBC_2.9", "GLIBC_2.39"])
        self.records = [dict(file="lurker", bundled=True, dependencies=[self.library])]
        self.members = {"lurker": tarfile.TarInfo("lurker")}

    def inspect(self):
        return _dependencies(self.records, self.members, {}, {"lurker": ["libc.so.6"]})

    @patch("lurker_lab.suites.packages.portable_gentoo._verify_library")
    def test_numeric_glibc_floor_and_host_library_digest(self, verify):
        self.assertEqual(self.inspect(), "2.39")
        self.assertEqual(verify.call_args.args[1], "a" * 64)
        self.library["name"] = "libother.so"
        with self.assertRaisesRegex(ValueError, "ELF runtime dependencies"):
            self.inspect()

    def test_unsafe_runtime_dependency(self):
        for path in ("/tmp/libc.so", "/usr/lib64/../../tmp/libc.so", "libc.so"):
            self.library["path"] = path
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "Unsafe"):
                self.inspect()
        self.library.update(path="../outside", bundled=True)
        with self.assertRaisesRegex(ValueError, "leaves"):
            self.inspect()


class PortableGentooPackage(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.GentooBundleControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.host = Identity("gentoo", "Linux", "x86_64", "6.18", "gentoo", "2.18", 1300, "", "", "", "")
        self.scratch = self.fixture.root / "empty"
        self.scratch.mkdir()
        self.inventory, self.dependencies = {}, []
        self.fixture.files, self.fixture.contents = {}, {}
        for name in ("lurker", "lurker-desktop"):
            self.fixture.files["usr/bin/" + name] = {"symlink": "../lib/lurker/bin/" + name}
        assets = {}
        for name in reader._ASSETS:
            data = name.encode()
            assets[name] = hashlib.sha256(data).hexdigest()
            self.fixture.files[name] = {"executable": False, "sha256": assets[name]}
            self.fixture.contents[name] = data
        injected = patch.object(reader, "_ASSETS", assets)
        injected.start()
        self.addCleanup(injected.stop)
        runtime = patch.object(reader, "_verify_library")
        self.check = runtime.start()
        self.addCleanup(runtime.stop)
        self.make_inventory()

    def add(self, name, data, executable=False):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        path = "usr/lib/lurker/" + name
        self.fixture.contents[path] = data
        record = {"sha256": hashlib.sha256(data).hexdigest(), "executable": executable}
        self.fixture.files[path] = record
        self.inventory[name] = record
        return record

    def make_inventory(self):
        products = ("lurker", "lurker-helper", "lurker-desktop")
        engine = "libexec/lurker/backends/"
        provenance = "share/lurker/provenance/"
        binary = bytearray(elf_fixture(("libc.so.6",)))
        binary[7] = 3
        library = dict(name="libc.so.6", path="/usr/lib64/libc.so.6", sha256="a" * 64,
                       bundled=False, required_versions=["GLIBC_2.39"])
        engines = ("lurker-luks", "cryfs", "gocryptfs", "lurker-veracrypt", "lurker-veracrypt-create", "cryptomator/runtime/bin/java")
        for name in [*("bin/" + name for name in products), *(engine + name for name in engines)]:
            self.add(name, bytes(binary), True)
            self.dependencies.append(dict(file=name, bundled=True, dependencies=[library]))
        for name in ("cryfs", "gocryptfs"):
            self.add(provenance + name + ".json", dict(backend=name, sha256=self.inventory[engine + name]["sha256"]))
        for name, data in luks.components(hashlib.sha256(binary).hexdigest()).items():
            self.add(name, data)
        self.add(engine + "private-libraries.json", {})
        self.add(provenance + "veracrypt-userspace/artifact-manifest.json", dict(
            backend="veracrypt-userspace", source_commit=fixtures.COMMIT,
            files={k: self.inventory[engine + k] for k in ("lurker-veracrypt", "lurker-veracrypt-create", "private-libraries.json")}))
        crypto = engine + "cryptomator/"
        self.add(crypto + "lurker-cryptomator", b"inert", True)
        self.add(crypto + "manifest.json", dict(
            backend="cryptomator", os="Linux", architecture="x86_64",
            files={name: self.inventory[crypto + name]["sha256"] for name in ("lurker-cryptomator", "runtime/bin/java")}))
        notices = self.add("share/lurker/licenses/rust/packages.json", dict(
            source_commit=fixtures.COMMIT, products=products, packages=["inert"]))
        self.add(provenance + "rust-binaries.json", dict(
            source_commit=fixtures.COMMIT, backend="binaries", rust_notices=dict(files={"packages.json": notices}),
            files={name: self.inventory["bin/" + name] for name in products}))
        self.add("share/lurker/manifest.json", dict(
            schema=1, source_commit=fixtures.COMMIT, files=self.inventory, os="Linux", architecture="x86_64",
            bundled_artifacts=luks.ARTIFACTS, desktop_runtime={"X11": True}, native_dependencies=self.dependencies,
            selected_backends=["luks", "luks1", "veracrypt", "cryfs", "gocryptfs", "cryptomator"]))

    def test_independent_file_matches_native_installer_inventory(self):
        package = self.fixture.bundle()
        result = reader.inspect_package(package, self.host, self.scratch)
        self.assertEqual(result["files"], self.fixture.files)
        self.assertEqual(result["product_commit"], fixtures.COMMIT)
        self.assertEqual(result["native"], {"architecture": "x86_64", "distribution": "gentoo",
                                            "source_commit": fixtures.COMMIT, "glibc_floor": "2.39"})
        self.check.assert_called_once()
        self.assertEqual(list(self.scratch.iterdir()), [])
        with self.assertRaisesRegex(ValueError, "revision"):
            reader.inspect_package(package, self.host, self.scratch, product_commit="b" * 40)

    def test_malformed_payload_even_with_updated_portage_checksums(self):
        root = "lurker-install/usr/lib/lurker/"
        for name, entry, reason in (
            ("bin/lurker", self.fixture.member(root + "bin/lurker", b"foreign", executable=True), "manifest"),
            ("bin/link", self.fixture.member(root + "bin/link", link="../../outside"), "leaves"),
            ("bin/extra", self.fixture.member(root + "bin/extra", b"changed"), "manifest"),
            ("bin/lurker-helper", self.fixture.member(root + "bin/lurker-helper", b"\x7fELF"), "ELF"),
            ("share/lurker/manifest.json", self.fixture.member(root + "share/lurker/manifest.json", b"{}"), "schema"),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, reason):
                package = self.fixture.bundle(payload_change=lambda entries: entries.update({root + name: entry}))
                reader.inspect_package(package, self.host, self.scratch)

    def test_changed_desktop_and_untrusted_archive_owner(self):
        name = "usr/share/applications/io.lurker.desktop.desktop"
        self.fixture.contents[name] = b"Exec=changed"
        with self.assertRaisesRegex(ValueError, "desktop integration"):
            reader.inspect_package(self.fixture.bundle(), self.host, self.scratch)
        with self.assertRaisesRegex(ValueError, "member metadata"):
            path = self.fixture.bundle(payload_change=lambda entries: setattr(entries["lurker-install"][0], "uid", 10))
            reader.inspect_package(path, self.host, self.scratch)

    def test_native_elf_interpreter_must_use_the_system_loader(self):
        data = bytearray(elf_fixture(("libc.so.6",)))
        data[7] = 3
        loader = b"/lib64/ld-linux-x86-64.so.2\0"
        struct.pack_into("<H", data, 56, 3)
        struct.pack_into("<IIQQQQ", data, 176, 3, 0, len(data), 0, 0, len(loader))
        self.assertEqual(reader._imports("lurker", bytes(data) + loader), [loader[:-1].decode(), "libc.so.6"])
        with self.assertRaisesRegex(ValueError, "interpreter"):
            reader._imports("lurker", bytes(data) + loader.replace(b"/lib64", b"/tmp/x"))
