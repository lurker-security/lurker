import hashlib
import io
import json
import lzma
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from packages.test_desktop_assets import artwork
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.packages import portable_pkg as pkg

from lurker_lab.suites.packages.portable_pkg_archive import elf_inputs, read_payload
from packages.test_elf_libraries import elf_fixture


def encode(value):
    return json.dumps(value).encode()


def file_record(data, executable=False):
    return {"sha256": hashlib.sha256(data).hexdigest(), "executable": executable}


def archive_bytes(data, *, links=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, (value, mode) in data.items():
            member = tarfile.TarInfo(name)
            member.uname, member.gname, member.mode = "root", "wheel", mode
            if links and name in links:
                member.type, member.linkname = tarfile.SYMTYPE, links[name]
            member.size = len(value)
            archive.addfile(member, io.BytesIO(value))
    return raw.getvalue()


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "input.pkg"
        self.products = {"bin/" + name: file_record(b"fixture", True)
                         for name in ("lurker", "lurker-helper", "lurker-desktop")}
        self.data = {"+COMPACT_MANIFEST": (b"{}", 0o644), "+MANIFEST": (b"{}", 0o644)}
        self.data.update({"/usr/local/" + name: (b"fixture", 0o755) for name in self.products})
        for name, data in artwork().items():
            self.products[name] = file_record(data)
            self.data["/usr/local/" + name] = (data, 0o644)

    def raw(self, **kwargs):
        self.data["/usr/local/share/lurker/manifest.json"] = (encode({"files": self.products}), 0o644)
        return archive_bytes(self.data, **kwargs)

    def test_inventory_without_extraction(self):
        self.path.write_bytes(lzma.compress(self.raw()))
        metadata, files, _, _, _ = read_payload(self.path)
        self.assertEqual(metadata["share/lurker/manifest.json"]["files"], self.products)
        self.assertEqual(len(files), len(self.products) + 1)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_both_archive_layers_must_end_cleanly(self):
        raw = self.raw()
        compressed = lzma.compress(raw)
        for value in (compressed[:-4], compressed + b"junk", compressed * 2,
                      lzma.compress(raw + b"extra"), lzma.compress(raw[:4096]),
                      lzma.compress(raw[:6144] + b"x" * 512 + raw[6656:])):
            with self.subTest(length=len(value)), self.assertRaises(ValueError):
                self.path.write_bytes(value)
                read_payload(self.path)

    def test_unlisted_file_is_rejected(self):
        self.data["/usr/local/share/lurker/extra"] = (b"", 0o644)
        self.path.write_bytes(lzma.compress(self.raw()))
        with self.assertRaisesRegex(ValueError, "exact payload"):
            read_payload(self.path)

    def test_link_cannot_traverse_a_file_or_escape(self):
        name = "libexec/lurker/link"
        path = "/usr/local/" + name
        self.data[path] = (b"", 0o777)
        for target in ("../../../etc/passwd", "../../bin/lurker/../lurker", "link"):
            self.products[name] = {"symlink": target}
            self.path.write_bytes(lzma.compress(self.raw(links={path: target})))
            with self.subTest(target=target), self.assertRaises(ValueError):
                read_payload(self.path)


class InterpreterTests(unittest.TestCase):
    def test_only_bsd_interpreters_can_be_declared(self):
        for name in (b"/libexec/ld-elf.so.1", b"/libexec/ld-elf.so.2", b"/tmp/loader"):
            data = bytearray(elf_fixture())
            struct.pack_into("<H", data, 56, 3)
            struct.pack_into("<I4xQ16xQ", data, 64 + 2 * 56, 3, len(data), len(name) + 1)
            data.extend(name + b"\0")
            if name.startswith(b"/tmp"):
                with self.assertRaisesRegex(ValueError, "interpreter"):
                    elf_inputs(bytes(data))
            else:
                self.assertEqual(elf_inputs(bytes(data)), ["libbase.so.1", name.decode()])


class PortablePkgTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "supplied.pkg"
        self.identity = Identity("freebsd", "FreeBSD", "amd64", "15.1", "", "", 1001, "/home/user", "", "", "")
        self.compact = {
            "name": "lurker", "origin": "security/lurker", "version": "0.1.0", "prefix": "/usr/local",
            "abi": "FreeBSD:15:amd64", "arch": "freebsd:15:x86:64", "licenses": ["GPLv3"],
            "categories": ["security"], "annotations": {"FreeBSD_version": "1501000"},
            "deps": {"pefs-kmod": {"origin": "sysutils/pefs-kmod", "version": "1"}},
        }
        self.manifest = {
            "schema": 1, "os": "FreeBSD", "architecture": "amd64", "desktop_runtime": {"X11": True},
            "selected_backends": ["cryfs", "cryptomator", "geli", "gocryptfs", "pefs", "veracrypt"],
            "host_tools": {name: "/sbin/" + name for name in pkg.HOST_TOOLS["FreeBSD"]},
            "native_dependencies": [],
        }
        self.manifest["host_tools"]["pefs"] = "/usr/local/sbin/pefs"
        for path in pkg.BSD_FILESYSTEM_TOOLS["FreeBSD"]:
            self.manifest["host_tools"][Path(path).name] = path
        self.payload = {path: (data, 0o644) for path, data in artwork().items()}
        self.binary = elf_fixture((), None)
        self.sha = hashlib.sha256(self.binary).hexdigest()
        self.notice = hashlib.sha256(b"license").hexdigest()
        for name in ("LURKER-LICENSE", "fonts/README.md", "fonts/InterTight-OFL.txt", "fonts/JetBrainsMono-OFL.txt"):
            self.payload[pkg.LICENSES + name] = (b"license", 0o644)
        for name in pkg.PRODUCTS:
            self.add_native("bin/" + name)
        target = {"os": "FreeBSD", "architecture": "amd64"}
        notices = encode({"products": list(pkg.PRODUCTS), "packages": ["fixture"]})
        self.payload[pkg.LICENSES + "rust/packages.json"] = (notices, 0o644)
        rust = target | {"backend": "binaries", "files": {p: {"sha256": self.sha} for p in pkg.PRODUCTS},
                         "rust_notices": {"files": {"packages.json": file_record(notices)}}}
        self.payload[pkg.PROVENANCE + "rust-binaries.json"] = (encode(rust), 0o644)
        for name in ("gocryptfs", "cryfs"):
            self.add_native(pkg.BACKENDS + name)
            self.payload[pkg.LICENSES + name + "/LICENSE"] = (b"license", 0o644)
            proof = {"backend": name, "sha256": self.sha, "license_files": {"LICENSE": self.notice}, "patches": {}}
            self.payload[pkg.PROVENANCE + name + ".json"] = (encode(proof), 0o644)
        self.add_native(pkg.CRYPTO + "runtime/bin/java")
        self.payload[pkg.CRYPTO + "lurker-cryptomator"] = (b"launch", 0o755)
        crypto = target | {"backend": "cryptomator", "files": {
            "runtime/bin/java": self.sha, "lurker-cryptomator": hashlib.sha256(b"launch").hexdigest()}}
        self.payload[pkg.CRYPTO + "manifest.json"] = (encode(crypto), 0o644)
        self.add_native(pkg.FREEBSD_BINARY)
        self.payload[pkg.PROVENANCE + "freebsd-guardian.json"] = (encode({
            "guardian_protocol": "freebsd-lkl-guardian-5", "binary_sha256": self.sha}), 0o644)
        self.add_native(pkg.BACKENDS + "lurker-veracrypt-bsd")
        veracrypt = {"binary_sha256": self.sha, "files": {"lurker-veracrypt-bsd": self.sha}}
        for name in ("VeraCrypt.txt", "wxWidgets.txt", "wxWidgets-LGPL.txt"):
            self.payload[pkg.LICENSES + "veracrypt-bsd/" + name] = (b"license", 0o644)
            veracrypt["files"]["licenses/" + name] = self.notice
        self.payload[pkg.PROVENANCE + "veracrypt-bsd/bsd-veracrypt-source.json"] = (encode(veracrypt), 0o644)

    def add_native(self, name):
        self.payload[name] = (self.binary, 0o755)
        self.manifest["native_dependencies"].append({"file": name, "bundled": True, "dependencies": []})

    def write(self, change=None):
        files = {name: file_record(value, mode == 0o755) for name, (value, mode) in self.payload.items()}
        payload = dict(self.payload)
        payload[pkg.MANIFEST] = (encode(self.manifest | {"files": files}), 0o644)
        if change:
            change(payload)
        installed = {"/usr/local/" + name: pair for name, pair in payload.items()}
        records = {name: {"sum": "1$" + hashlib.sha256(value).hexdigest(), "uname": "root", "gname": "wheel",
                          "perm": format(mode, "04o")} for name, (value, mode) in installed.items()}
        controls = {"+COMPACT_MANIFEST": (encode(self.compact), 0o644),
                    "+MANIFEST": (encode(self.compact | {"files": records}), 0o644)}
        self.path.write_bytes(lzma.compress(archive_bytes(controls | installed)))

    def inspect(self, **kwargs):
        return pkg.inspect_package(self.path, self.identity, self.root, **kwargs)

    def test_dragonfly_base_pthread_alias_is_exact(self):
        dep = {"name": "libpthread.so.0", "path": "/usr/lib/thread/libthread_xu.so.2",
               "sha256": "a" * 64, "bundled": False}
        manifest = {"os": "DragonFly", "native_dependencies": [
            {"file": "bin/lurker", "bundled": True, "dependencies": [dep]}],
            "host_tools": {name: "/sbin/" + name for name in pkg.HOST_TOOLS["DragonFly"]}}
        needed = {"bin/lurker": {"libpthread.so.0"}}
        pkg._check_dependencies(manifest, needed, str)
        dep["path"] = "/usr/lib/thread/other.so.2"
        with self.assertRaisesRegex(ValueError, "host library"):
            pkg._check_dependencies(manifest, needed, str)

    def test_complete_native_admission_with_unknown_revision(self):
        self.write()
        queries = ["FreeBSD:15:amd64", "freebsd:15:x86:64", "1501000",
                   "pefs-kmod-1", "pefs-kmod\t1\tsysutils/pefs-kmod", "FreeBSD_version\t1501000"]
        with (patch.object(pkg, "_query", side_effect=queries) as query, patch.object(pkg, "administrator_file"),
              patch.object(pkg, "dependency_paths", return_value={"/usr/local/sbin/pefs"})):
            result = self.inspect(product_commit="a" * 40)
        self.assertEqual(query.call_count, len(queries))
        self.assertIsNone(result["product_commit"])
        self.assertEqual(result["files"]["usr/local/bin/lurker"]["sha256"], self.sha)
        self.assertEqual(result["native"], {"abi": self.compact["abi"], "altabi": self.compact["arch"],
                                            "osreldate": "1501000", "system": "FreeBSD", "dependencies": self.compact["deps"]})
        self.assertEqual(result["version"], "0.1.0")

    def test_commit_and_host_must_match(self):
        self.manifest["source_commit"] = "a" * 40
        self.write()
        with self.assertRaisesRegex(ValueError, "revisions"):
            self.inspect(product_commit="b" * 40)
        with patch.object(pkg, "administrator_file"), patch.object(pkg, "_query", return_value="DragonFly:6.6:x86:64"):
            with self.assertRaisesRegex(ValueError, "native abi"):
                self.inspect()

    def test_no_query_before_validation(self):
        with patch.object(pkg, "_query") as query:
            self.write(lambda p: p.update({"bin/lurker": (b"changed", 0o755)}))
            with self.assertRaisesRegex(ValueError, "payload differs"):
                self.inspect()
            self.compact["scripts"] = {"post-install": "exit 1"}
            self.write()
            with self.assertRaisesRegex(ValueError, "unapproved"):
                self.inspect()
            self.compact.pop("scripts")
            self.payload["share/lurker/unexpected"] = (b"x", 0o644)
            self.write()
            with self.assertRaisesRegex(ValueError, "unexpected"):
                self.inspect()
            query.assert_not_called()

    def test_cryfs_qualification_marker_blocks_an_otherwise_unpatched_package(self):
        path = pkg.PROVENANCE + "cryfs.json"
        proof = json.loads(self.payload[path][0])
        proof["qualification_only"] = {"rename_variant": "candidate"}
        self.payload[path] = (encode(proof), 0o644)
        self.write()
        with self.assertRaisesRegex(ValueError, "provenance: cryfs"):
            self.inspect()

    def test_dangerous_external_library_and_missing_engine(self):
        self.manifest["native_dependencies"][0]["dependencies"] = [
            {"name": "libbad.so", "path": "/tmp/libbad.so", "sha256": self.sha, "bundled": False}]
        self.write()
        with self.assertRaisesRegex(ValueError, "host library"):
            self.inspect()
        self.payload.pop(pkg.BACKENDS + "cryfs")
        self.write()
        with self.assertRaisesRegex(ValueError, "cryfs"):
            self.inspect()

    def test_extra_dependency_is_rejected_before_install(self):
        self.write()
        with (patch.object(pkg, "administrator_file"), patch.object(pkg, "dependency_paths", return_value={}),
              patch.object(pkg, "_query", side_effect=["FreeBSD:15:amd64", "freebsd:15:x86:64", "1501000"])):
            with self.assertRaisesRegex(ValueError, "unrelated dependencies"):
                self.inspect()
