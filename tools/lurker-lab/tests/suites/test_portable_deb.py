"""Inert controls for independent DEB inspection."""

import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites import portable_deb as deb
from lurker_lab.suites.deb_package import DEPENDENCIES


def archive(path, files):
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as output:
        for name, value in files.items():
            item = tarfile.TarInfo("./" + name)
            if isinstance(value, str):
                item.type, item.mode, item.linkname = tarfile.SYMTYPE, 0o777, value
                output.addfile(item)
            else:
                item.size = len(value)
                output.addfile(item, io.BytesIO(value))
    return path


def container(path, control=b"controls", data=b"data"):
    with path.open("wb") as stream:
        stream.write(b"!<arch>\n")
        for name, content in (("debian-binary", b"2.0\n"), ("control.tar", control), ("data.tar", data)):
            stream.write(f"{name:16}{0:12}{0:6}{0:6}{100644:8}{len(content):<10}`\n".encode())
            stream.write(content)
            if len(content) % 2:
                stream.write(b"\n")
    return path


DEPENDS = ", ".join(sorted(DEPENDENCIES - {"libc6"}) + ["libc6 (>= 2.39)", "sudo | pkexec"])
CONTROL = (f"Package: lurker\nArchitecture: amd64\nVersion: 0.1.0\nDepends: {DEPENDS}\n"
           "Description: test\nMaintainer: test\n").encode()


class DebControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_container_extent_and_single_file(self):
        path = container(self.root / "input")
        deb.check_container(path)
        raw = path.read_bytes()
        for bad in (raw + b"extra", raw[:-1], raw.replace(b"control.tar", b"control.xxx")):
            path.write_bytes(bad)
            with self.assertRaises(ValueError):
                deb.check_container(path)
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaisesRegex(ValueError, "regular"):
            deb.check_container(link)

    def test_only_one_plain_control(self):
        path = archive(self.root / "ctrl", {"control": CONTROL})
        self.assertEqual(deb.control(path), ("0.1.0", "2.39"))
        path.write_bytes(path.read_bytes() + b"hidden")
        with self.assertRaisesRegex(ValueError, "end records"):
            deb.control(path)
        for files in ({"postinst": b"script", "control": CONTROL}, {"control": "link"}):
            with self.assertRaises(ValueError):
                deb.control(archive(path, files))

    def test_reject_wrong_product_and_unapproved_dependencies(self):
        for bad in (CONTROL.replace(b"amd64", b"arm64"), CONTROL.replace(b"lurker", b"other"),
                    CONTROL + b"Version: 0.2\n", CONTROL + b"Replaces: unrelated\n",
                    CONTROL.replace(b"fuse3,", b"fuse3 | other,"), CONTROL.replace(b"sudo", b"other"),
                    CONTROL.replace(b"libc6 (>= 2.39)", b"libc6"), CONTROL.replace(b"mount,", b"")):
            with self.subTest(control=bad), self.assertRaises(ValueError):
                deb.control(archive(self.root / "ctrl", {"control": bad}))

    @patch.object(subprocess, "run")
    def test_registered_native_dependencies_and_glibc_floor(self, run):
        query = subprocess.CompletedProcess([], 1, "".join(f"{p}\tamd64\tii \t2.41\n"
                                                           for p in sorted(DEPENDENCIES | {"sudo"})))
        run.side_effect = [query, subprocess.CompletedProcess([], 0)]
        deb.check_runtime("2.39")
        self.assertEqual(run.call_args.args[0][1:], ["--compare-versions", "2.41", "ge", "2.39"])
        run.side_effect = [query, subprocess.CompletedProcess([], 1)]
        with self.assertRaisesRegex(ValueError, "2.43"):
            deb.check_runtime("2.43")
        query.stdout = query.stdout.replace("mount\tamd64", "mount\ti386").replace("sudo", "other")
        run.side_effect = [query]
        with self.assertRaisesRegex(ValueError, "mount, sudo"):
            deb.check_runtime("2.39")
