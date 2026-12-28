import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[4] / "tools/lurker-build/src"
sys.path.insert(0, str(SCRIPTS / "packaging"))
SPEC = importlib.util.spec_from_file_location("build_bsd_package", SCRIPTS / "packaging/build-bsd-package.py")
BSD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BSD)


class NativeDependencyTests(unittest.TestCase):
    def test_fresh_packages_have_no_service_hooks(self):
        for system in ("FreeBSD", "DragonFly", "NetBSD", "OpenBSD"):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temp, \
                    patch.object(BSD, "command", return_value="test"):
                work = Path(temp)
                prefix = work / "prefix"
                prefix.mkdir()
                args = (prefix, work, ["bin/lurker"], "1.0.0", "Lurker")
                if system == "NetBSD":
                    BSD.netbsd_package(*args, [])
                elif system == "OpenBSD":
                    BSD.openbsd_package(*args, {}, [])
                else:
                    BSD.pkg_package(system, *args, [])
                    self.assertNotIn("scripts", json.loads((work / "meta/+MANIFEST").read_text()))
                self.assertEqual((work / "plist").read_text(), "@owner root\n@group wheel\nbin/lurker\n")

    def test_freebsd_uses_the_native_pefs_utility_owner(self):
        manifest = {"selected_backends": ["pefs"], "host_tools": {"pefs": "/usr/local/sbin/pefs"},
                    "native_dependencies": []}
        _, paths = BSD.dependency_paths("FreeBSD", manifest, False)
        self.assertEqual(paths, ["/usr/local/sbin/pefs"])
        with patch.object(BSD, "command", side_effect=["pefs-kmod-1", "pefs-kmod 1 sysutils/pefs-kmod"]):
            self.assertEqual(BSD.pkg_dependencies(paths), {"pefs-kmod": {"origin": "sysutils/pefs-kmod", "version": "1"}})
        with patch.object(BSD, "command", side_effect=["other-1", "other 1 sysutils/other"]):
            with self.assertRaisesRegex(ValueError, "pefs-kmod"):
                BSD.pkg_dependencies(paths)

    def test_netbsd_accepts_newer_runtime_packages_and_keeps_exact_build_owners(self):
        owners = ["fuse-ntfs-3g-2022.10.3nb1", "sudo-1.9.17p1"]
        with tempfile.TemporaryDirectory() as folder, patch.object(
                BSD, "command", side_effect=[*owners, "x86_64", "20250101", ""]) as command:
            work = Path(folder)
            _, dependencies = BSD.netbsd_package(work, work, ["bin/lurker"], "1.0.0", "Lurker", ["ntfs-3g", "sudo"])
            self.assertEqual(dependencies, owners)
            args = command.call_args.args
            self.assertEqual(args[args.index("-P") + 1], "fuse-ntfs-3g>=2022.10.3nb1 sudo>=1.9.17p1")

    def test_netbsd_build_info_is_public_under_a_private_umask(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(BSD, "command", return_value="fixture"):
            work = Path(folder)
            old = os.umask(0o077)
            try:
                BSD.netbsd_package(work, work, ["bin/lurker"], "1.0.0", "Lurker", [])
                self.assertEqual((work / "build-info").stat().st_mode & 0o777, 0o644)
                self.assertEqual((work / "plist").stat().st_mode & 0o777, 0o600)
            finally:
                os.umask(old)

    def test_freebsd_declares_dynamically_loaded_fuse3_and_rejects_changed_provider(self):
        path = "/usr/local/lib/libfuse3.so.3.18.3"
        host = {"api": "fuse3", "path": path, "sha256": "a" * 64}
        manifest = {"host_tools": {}, "selected_backends": ["cryptomator"],
                    "host_fuse": {"cryptomator": host}}
        with patch.object(BSD, "staged_libraries", return_value={}), \
                patch.object(BSD.STAGE, "administrator_file", return_value=Path(path)), \
                patch.object(BSD.STAGE, "digest", return_value="a" * 64):
            libraries, external = BSD.dependency_paths("FreeBSD", manifest, False)
            self.assertEqual(libraries, {path: "libfuse3.so.3.18.3"})
            self.assertEqual(external, [path])
            host["sha256"] = "b" * 64
            with self.assertRaisesRegex(ValueError, "native FUSE3"):
                BSD.dependency_paths("FreeBSD", manifest, False)
            host["sha256"] = "a" * 64
            host["api"] = "fuse2"
            with self.assertRaisesRegex(ValueError, "native FUSE3"):
                BSD.dependency_paths("FreeBSD", manifest, False)
            manifest["host_fuse"] = {}
            with self.assertRaisesRegex(ValueError, "native FUSE3"):
                BSD.dependency_paths("FreeBSD", manifest, False)


class PackagePayloadTests(unittest.TestCase):
    payload = {"bin/lurker": b"native binary", "share/lurker/manifest.json": b"staged manifest"}
    manifest = {"files": {
        "bin/lurker": {"sha256": hashlib.sha256(payload["bin/lurker"]).hexdigest(), "executable": True},
        "bin/lurker-link": {"symlink": "lurker"},
    }}
    manifest_digest = hashlib.sha256(payload["share/lurker/manifest.json"]).hexdigest()

    def verify(self, *, use_pkg=False, omit=None, path_override=None, extra_mode=0, link="lurker", user="root"):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "package.tgz"
            with tarfile.open(path, "w:gz") as archive:
                for name in sorted(set(self.payload) | {"bin/lurker-link"}):
                    if name == omit:
                        continue
                    ident = "/usr/local/" + name if use_pkg else name
                    if path_override and name == "bin/lurker":
                        ident = path_override
                    entry = tarfile.TarInfo(ident)
                    entry.uid = entry.gid = 1300 if use_pkg else 0
                    entry.uname, entry.gname = user, "wheel"
                    entry.mode = (0o755 | extra_mode) if name == "bin/lurker" else 0o644
                    if name == "bin/lurker-link":
                        entry.type, entry.linkname = tarfile.SYMTYPE, link
                        archive.addfile(entry)
                    else:
                        data = self.payload[name]
                        entry.size = len(data)
                        archive.addfile(entry, io.BytesIO(data))
            BSD.verify_package(path, "/usr/local", self.manifest, self.manifest_digest, use_pkg)

    def test_pkg_uses_named_owners_and_pkg_create_uses_root_ids(self):
        self.verify()
        self.verify(use_pkg=True)
        with self.assertRaisesRegex(ValueError, "owner"):
            self.verify(use_pkg=True, user="adjutant")

    def test_package_cannot_omit_staged_payload(self):
        with self.assertRaisesRegex(ValueError, "omitted"):
            self.verify(omit="bin/lurker")

    def test_package_cannot_relocate_or_change_link(self):
        with self.assertRaisesRegex(ValueError, "entry"):
            self.verify(use_pkg=True, path_override="/usr/local/sbin/lurker")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.verify(link="/etc/passwd")

    def test_package_cannot_add_setuid_or_writable_mode(self):
        for mode in (0o4000, 0o022):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "permissions"):
                self.verify(extra_mode=mode)

    def test_payload_must_keep_files_and_backends_in_scope(self):
        executable = self.manifest["files"]["bin/lurker"]
        files = {"bin/lurker": executable, "bin/lurker-helper": executable}
        manifest = {"selected_backends": ["geli"], "files": files}
        self.assertIn("bin/lurker", BSD.payload_files(manifest, "FreeBSD"))
        with self.assertRaisesRegex(ValueError, "matrix"):
            BSD.payload_files(manifest, "NetBSD")
        files["bin/sudo"] = executable
        with self.assertRaisesRegex(ValueError, "layout"):
            BSD.payload_files(manifest, "FreeBSD")

    def test_native_desktop_rejects_damaged_library(self):
        with tempfile.TemporaryDirectory() as directory:
            lib = Path(directory) / "lib"
            lib.mkdir()
            (lib / "libX11.so.1").write_bytes(b"\0" * 4096)
            with patch.dict(BSD.PREFIXES, {"FreeBSD": directory}), self.assertRaisesRegex(ValueError, "not ELF"):
                BSD.find_display_libraries("FreeBSD")

    def test_desktop_requires_all_public_assets_and_only_allows_the_specific_hidpi_path(self):
        files = {name: self.manifest["files"]["bin/lurker"] for name in BSD.PRODUCTS}
        paths = set(BSD.unix_paths().values())
        for system, backend in (("FreeBSD", "geli"), ("DragonFly", "luks1"),
                                ("NetBSD", "cgd"), ("OpenBSD", "softraid")):
            manifest = {"selected_backends": [backend], "files": files.copy()}
            with self.subTest(system=system):
                with self.assertRaisesRegex(ValueError, "missing the launcher"):
                    BSD.payload_files(manifest, system)
                manifest["files"].update({name: {"sha256": "a" * 64, "executable": False} for name in paths})
                self.assertTrue(paths <= set(BSD.payload_files(manifest, system)))
                manifest["files"]["share/icons/hicolor/512x512@2/apps/other.png"] = {}
                with self.assertRaisesRegex(ValueError, "packing-list"):
                    BSD.payload_files(manifest, system)

    def test_pkg_retains_jextract_names_without_allowing_plist_directives(self):
        executable = self.manifest["files"]["bin/lurker"]
        files = {"bin/lurker": executable, "bin/lurker-helper": executable}
        name = "libexec/lurker/backends/cryptomator/source/fuse_h$shared.java"
        files[name] = {"sha256": "0" * 64, "executable": False}
        manifest = {"selected_backends": ["cryptomator"], "files": files}
        self.assertIn(name, BSD.payload_files(manifest, "FreeBSD"))
        for unsafe in [name + "\n@exec command", name + "@exec"]:
            files[unsafe] = files[name]
            with self.assertRaisesRegex(ValueError, "packing-list"):
                BSD.payload_files(manifest, "FreeBSD")
            del files[unsafe]
