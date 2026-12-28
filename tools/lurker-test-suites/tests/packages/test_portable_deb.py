"""Inert controls for independent DEB inspection."""

import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.packages import portable_deb as deb
from lurker_lab.common.formats.deb_package import DEPENDENCIES
from lurker_lab.suites.packages.portable_deb_elf import LOADER, check_libraries, elf_info
from packages.test_elf_libraries import elf_fixture


def archive(path, files, executables=()):
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as output:
        for name, value in files.items():
            item = tarfile.TarInfo("./" + name)
            if isinstance(value, str):
                item.type, item.mode, item.linkname = tarfile.SYMTYPE, 0o777, value
                output.addfile(item)
            else:
                item.size = len(value)
                item.mode = 0o755 if name in executables else 0o644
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


def versioned_elf():
    data = bytearray(elf_fixture(("libc.so.6",), None))
    data.extend(b"GLIBC_2.39\0")
    struct.pack_into("<QQ", data, 96, len(data), len(data))
    struct.pack_into("<Q", data, 0x118, len(data) - 0x300)
    struct.pack_into("<QQ", data, 152, 96, 96)
    struct.pack_into("<QQQQQQ", data, 0x130, 0x6ffffffe, 0x400200, 0x6fffffff, 1, 0, 0)
    struct.pack_into("<HHIII", data, 0x200, 1, 1, 1, 16, 0)
    struct.pack_into("<IHHII", data, 0x210, 0, 0, 2, 11, 0)
    struct.pack_into("<H", data, 56, 3)
    interpreter = LOADER.encode() + b"\0"
    struct.pack_into("<IIQQQQQQ", data, 176, 3, 4, 0x240, 0x400240, 0, len(interpreter), len(interpreter), 1)
    data[0x240:0x240+len(interpreter)] = interpreter
    return bytes(data)


class DebElfTests(unittest.TestCase):
    def test_read_abi_and_interpreter_from_executable(self):
        self.assertEqual(elf_info(versioned_elf()), (None, {"libc.so.6": {"GLIBC_2.39"}, LOADER: set()}, set()))

    def test_invalid_version_chain_loader_or_developer_search_path(self):
        for offset, value in ((0x21c, 16), (0x240, 0), (0x130, 29), (0x138, 0x500000)):
            data = bytearray(versioned_elf())
            struct.pack_into("<Q", data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                elf_info(bytes(data))

    def test_untrusted_paths_never_select_host_files(self):
        with self.assertRaisesRegex(ValueError, "library name"):
            check_libraries({"../../unexpected": set()})


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(record):
    return json.dumps(record).encode()


def release(commit):
    """Construct inert native streams and their independent nested inventories."""
    platform = {"schema": 1, "architecture": "x86_64", "os": "Linux", "source_commit": commit}
    files = {p: versioned_elf() for p in deb.EXECUTABLES}
    for name in ("linux-filesystem", "luks-userspace"):
        files[deb.PROVENANCE + name + ".json"] = b"{}"
    files[deb.JAVA + "lurker-cryptomator"] = b"#!/bin/sh\n"
    files[deb.JAVA + "runtime/lib/server/libjvm.so"] = versioned_elf()
    for name in ("runtime/lib/modules", "mods/lurker-cryptomator-1.0.0.jar", "licenses/CRYPTOMATOR-NOTICES.md"):
        files[deb.JAVA + name] = b"data"
    files[deb.JAVA + "manifest.json"] = encoded(platform | {
        "backend": "cryptomator", "mount": {"runtime": "libfuse3"},
        "files": {k.removeprefix(deb.JAVA): sha(v) for k, v in files.items() if k.startswith(deb.JAVA)}})

    def record(name):
        return {"sha256": sha(files[name]), "executable": name in deb.EXECUTABLES}

    for name in ("LURKER-LICENSE", "fonts/InterTight-OFL.txt", "fonts/JetBrainsMono-OFL.txt", "fonts/README.md"):
        files[deb.LICENSES + name] = b"notice"
    notices = deb.LICENSES + "rust/packages.json"
    files[notices] = encoded({"source_commit": commit, "products": deb.PRODUCTS, "packages": ["crate"]})
    files[deb.PROVENANCE + "rust-binaries.json"] = encoded(platform | {
        "backend": "binaries", "files": {p: {"sha256": sha(files["bin/" + p])} for p in deb.PRODUCTS},
        "rust_notices": {"files": {"packages.json": record(notices)}}})
    for name in ("cryfs", "gocryptfs"):
        files[deb.LICENSES + name + "/LICENSE"] = b"license"
        files[deb.PROVENANCE + name + ".json"] = encoded({
            "backend": name, "sha256": sha(files[deb.BACKENDS + name]), "license_files": {"LICENSE": sha(b"license")}})
    provenance = deb.PROVENANCE + deb.VERA
    helpers = {p: {"sha256": sha(files[deb.BACKENDS + p])} for p in ("lurker-veracrypt", "lurker-veracrypt-create")}
    libraries = encoded({"helpers": helpers})
    files[deb.BACKENDS + "private-libraries.json"] = files[provenance + "private-libraries.json"] = libraries
    for name, helper in (("creator-source.json", "lurker-veracrypt-create"),
                         ("userspace-crypto-source.json", "lurker-veracrypt")):
        files[provenance + name] = encoded({"binary_sha256": helpers[helper]["sha256"],
                                            "private_libraries_sha256": sha(libraries)})
    notice = deb.LICENSES + deb.VERA + "VeraCrypt.txt"
    files[notice] = b"license"
    vera = {p.removeprefix(provenance): record(p) for p in files if p.startswith(provenance)}
    vera.update({p: record(deb.BACKENDS + p) for p in helpers})
    vera["licenses/VeraCrypt.txt"] = record(notice)
    files[provenance + "artifact-manifest.json"] = encoded(platform | {"backend": "veracrypt-userspace", "files": vera})
    deps = [{"name": name, "bundled": False, "sha256": "a" * 64, "required_versions": versions,
             "path": name if name == LOADER else "/usr/lib/x86_64-linux-gnu/" + name}
            for name, versions in ((LOADER, []), ("libc.so.6", ["GLIBC_2.39"]))]
    files[deb.MANIFEST] = encoded(platform | {
        "selected_backends": ["cryfs", "gocryptfs", "cryptomator", "luks", "luks1", "veracrypt"],
        "bundled_artifacts": ["cryfs", "gocryptfs", "cryptomator", "veracrypt-userspace", "luks-userspace"],
        "userspace_filesystem": {"bundled": True, "helper": "lurker-fs", "protocol": 5,
                                 "contract": "private-crypto-external-filesystem"},
        "desktop_runtime": {"system_fonts": "Fontconfig"}, "self_contained": False,
        "native_dependencies": [{"file": p, "bundled": True, "dependencies": deps}
                                for p, v in files.items() if v.startswith(b"\x7fELF")],
        "files": {p: record(p) for p in files}})
    result = {deb.PREFIX + p: v for p, v in files.items()}
    result.update({p: b"integration" for p in deb.ASSETS})
    result.update({"usr/bin/" + n: "../lib/lurker/bin/" + n for n in ("lurker", "lurker-desktop")})
    return result


class DebPayloadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.control = archive(self.root / "control.tar", {"control": CONTROL})
        self.package = container(self.root / "input")
        self.files = release("a" * 40)
        self.executables = {deb.PREFIX + name for name in deb.EXECUTABLES}

    def inspect(self, host="debian", commit=None):
        identity = Identity(host, "Linux", "x86_64", "kernel", host, "release", 1000, "/", "host", "boot", "sudo")
        data = archive(self.root / "data.tar", self.files, self.executables)
        with (patch.object(deb, "native_tar", side_effect=[self.control, data]),
              patch.object(deb, "ASSETS", {p: sha(b"integration") for p in deb.ASSETS}),
              patch.object(deb, "check_runtime") as runtime, patch.object(deb, "check_libraries") as libraries):
            result = deb.inspect_package(self.package, identity, self.root, product_commit=commit)
        runtime.assert_called_once_with("2.39")
        libraries.assert_called_once_with({LOADER: set(), "libc.so.6": {"GLIBC_2.39"}})
        return result

    def test_direct_input_and_unknown_revision(self):
        for host in ("debian", "ubuntu"):
            result = self.inspect(host)
            self.assertEqual(result["version"], "0.1.0")
            self.assertEqual(result["product_commit"], "a" * 40)
            self.assertEqual(result["native"], {"architecture": "amd64"})
            self.assertEqual(result["files"].keys(), self.files.keys())
        self.files = release(None)
        self.assertIsNone(self.inspect(commit="b" * 40)["product_commit"])

    def test_private_workers_require_their_assigned_names_and_modes(self):
        from lurker_lab.suites.packages.linux_delivery import check_library
        for key in deb.PROGRAMS:
            with self.subTest(key=key):
                check_library(key)
                with self.assertRaises(ValueError):
                    check_library("bin/" + key.split("/")[-1])
                self.executables.remove(deb.PREFIX + key)
                with self.assertRaisesRegex(ValueError, "missing DEB executable"):
                    self.inspect()
                self.executables.add(deb.PREFIX + key)

    def test_mismatched_host_and_source(self):
        with self.assertRaisesRegex(ValueError, "worker"):
            self.inspect("fedora")
        with self.assertRaisesRegex(ValueError, "source revision"):
            self.inspect(commit="b" * 40)

    def test_changes_to_files_links_permissions_and_layout(self):
        for name, bad in (("usr/bin/lurker", "../lib/lurker/bin/lurker-helper"),
                          ("usr/share/icons/hicolor/48x48/apps/io.lurker.desktop.png", b"different"),
                          (deb.PREFIX + deb.JAVA + "runtime/alias", "../../../../../../escape"),
                          (deb.PREFIX + "bin/lurker", b"script"),
                          (deb.PREFIX + deb.LICENSES + "LURKER-LICENSE", b"changed"),
                          ("usr/../etc/file", b"extra"), ("etc/file", b"extra")):
            with self.subTest(name=name), patch.dict(self.files, {name: bad}), self.assertRaises(ValueError):
                self.inspect()
        self.executables.remove(deb.PREFIX + deb.BACKENDS + "cryfs")
        with self.assertRaisesRegex(ValueError, "missing DEB executable"):
            self.inspect()

    def test_loader_relative_binary_is_resolved_once_within_the_payload(self):
        key = deb.PREFIX + deb.MANIFEST
        manifest = json.loads(self.files[key])
        rows = manifest["native_dependencies"]
        row = next(item for item in rows if item["file"] == "bin/lurker")
        row["file"] = "bin/../bin/lurker"
        self.files[key] = json.dumps(manifest).encode()
        self.inspect()
        rows.append(dict(row, file="bin/lurker"))
        self.files[key] = json.dumps(manifest).encode()
        with self.assertRaisesRegex(ValueError, "duplicate DEB binary"):
            self.inspect()
        rows.pop()
        row["file"] = "bin/../../bin/lurker"
        self.files[key] = json.dumps(manifest).encode()
        with self.assertRaisesRegex(ValueError, "leaves the payload"):
            self.inspect()

    def test_false_nested_identity_and_abi_claims(self):
        key = deb.PREFIX + deb.MANIFEST
        for old, new in ((b"GLIBC_2.39", b"GLIBC_2.38"), (b"x86_64", b"arm64"),
                         (b'"cryfs",', b'"other",'), (b'"executable": true', b'"executable": 1'),
                         (b'"protocol": 5', b'"protocol": 4'), (b"/usr/lib/", b"/tmp/"),
                         (b"veracrypt-userspace", b"veracrypt-create"), (b"a" * 40, b"b" * 40)):
            with self.subTest(old=old), patch.dict(self.files, {key: self.files[key].replace(old, new)}):
                with self.assertRaises(ValueError):
                    self.inspect()
        self.control = archive(self.control, {"control": CONTROL.replace(b"2.39", b"2.38")})
        with self.assertRaisesRegex(ValueError, "libc floor"):
            self.inspect()
