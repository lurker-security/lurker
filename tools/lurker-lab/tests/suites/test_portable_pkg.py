import hashlib
import io
import json
import lzma
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

from lurker_lab.suites.portable_pkg_archive import elf_inputs, read_payload
from test_elf_libraries import elf_fixture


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

    def raw(self, **kwargs):
        self.data["/usr/local/share/lurker/manifest.json"] = (encode({"files": self.products}), 0o644)
        return archive_bytes(self.data, **kwargs)

    def test_inventory_without_extraction(self):
        self.path.write_bytes(lzma.compress(self.raw()))
        metadata, files, _, _, _ = read_payload(self.path)
        self.assertEqual(metadata["share/lurker/manifest.json"]["files"], self.products)
        self.assertEqual(len(files), 4)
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
