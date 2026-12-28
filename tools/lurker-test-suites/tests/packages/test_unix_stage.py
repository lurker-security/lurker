import hashlib
import io
from pathlib import Path
import platform
from types import SimpleNamespace
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.common.formats.unix_stage import MANIFEST, PRODUCTS, inspect_archive, main


COMMIT = "a" * 40


def payload(commit=COMMIT, *, loader_relative=False):
    files = {"bin/" + name: b"\x7fELF\x02\x01" + b"\0" * 12 + b"\x3e\0" + name.encode() for name in PRODUCTS}
    files["share/lurker/licenses/LURKER-LICENSE"] = b"Fixture notice\n"
    files["share/lurker/licenses/rust/fixture/LICENSE"] = b"Fixture dependency notice\n"
    files["share/lurker/licenses/rust/packages.json"] = json_bytes({"source_commit": commit, "products": list(PRODUCTS), "packages": [{"name": "fixture"}]})
    rust = {"source_commit": commit, "backend": "binaries",
            "files": {name: {"sha256": hashlib.sha256(files["bin/" + name]).hexdigest()} for name in PRODUCTS},
            "rust_notices": {"files": {name.removeprefix("share/lurker/licenses/rust/"):
                                {"sha256": hashlib.sha256(data).hexdigest(), "executable": False}
                                for name, data in files.items() if name.startswith("share/lurker/licenses/rust/")}}}
    files["share/lurker/provenance/rust-binaries.json"] = json_bytes(rust)
    if loader_relative:
        files["lib/libfixture.so"] = b"inert native dependency fixture"
    manifest = {"schema": 1, "source_commit": commit, "os": "Linux", "architecture": "x86_64", "selected_backends": [],
                "bundled_artifacts": [],
                "desktop_runtime": {"renderer": "Slint/winit software renderer"},
                "native_dependencies": [{"file": "bin/" + name, "bundled": True, "dependencies": []} for name in PRODUCTS],
                "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "executable": name.startswith("bin/")} for name, data in files.items()}}
    if loader_relative:
        manifest["native_dependencies"][0]["dependencies"] = [{"name": "libfixture.so", "path": "bin/../lib/libfixture.so",
            "bundled": True, "sha256": hashlib.sha256(files["lib/libfixture.so"]).hexdigest(), "required_versions": []}]
    return files, manifest


class UnixStageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def archive(self, files, manifest, extra=()):
        path = self.root / "staged.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, data in {**files, MANIFEST: json_bytes(manifest)}.items():
                entry = tarfile.TarInfo("lurker/" + name)
                entry.mode = 0o755 if manifest["files"].get(name, {}).get("executable") else 0o644
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            for entry in extra:
                archive.addfile(entry)
        return path

    def inspect(self, files, manifest, extra=()):
        path = self.archive(files, manifest, extra)
        return inspect_archive(path, sha256_file(path), COMMIT, "Linux", "x86_64")

    def test_complete_payload_and_rust_provenance_are_verified(self):
        files, manifest = payload()
        result = self.inspect(files, manifest)
        self.assertTrue(result["valid"])
        self.assertEqual(result["products"], sorted(PRODUCTS))
        self.assertEqual(result["manifest"]["files"], manifest["files"])

    @unittest.skipUnless(platform.system() in {'FreeBSD', 'NetBSD', 'OpenBSD', 'DragonFly'}, 'requires the native BSD dynamic loader')
    def test_bsd_loader_exception_preserves_platform_path_ownership_and_digest_checks(self):
        system = platform.system()
        loader = Path({'FreeBSD': '/libexec/ld-elf.so.1', 'NetBSD': '/libexec/ld.elf_so',
                       'OpenBSD': '/usr/libexec/ld.so', 'DragonFly': '/libexec/ld-elf.so.2'}[system])
        files, manifest = payload()
        manifest.update(os=system, architecture='amd64')
        dependency = {'name': loader.name, 'path': str(loader), 'bundled': False,
                      'sha256': sha256_file(loader), 'required_versions': []}
        manifest['native_dependencies'][0]['dependencies'] = [dependency]
        archive = self.archive(files, manifest)
        self.assertTrue(inspect_archive(archive, sha256_file(archive), COMMIT, system, 'amd64')['valid'])
        original_stat = Path.stat
        for kind in ('foreign-os', 'caller-alias', 'writable-loader', 'caller-owned-loader', 'changed-digest'):
            with self.subTest(kind=kind):
                manifest.update(os='Linux' if kind == 'foreign-os' else system)
                alias = self.root / 'loader-alias'
                if kind == 'caller-alias': alias.symlink_to(loader)
                dependency.update(path=str(alias) if kind == 'caller-alias' else str(loader),
                                  sha256='0' * 64 if kind == 'changed-digest' else sha256_file(loader))
                archive = self.archive(files, manifest)
                def observe(path, *args, **kwargs):
                    value = original_stat(path, *args, **kwargs)
                    if path == loader and kind in {'writable-loader', 'caller-owned-loader'}:
                        return SimpleNamespace(st_uid=1 if kind == 'caller-owned-loader' else value.st_uid,
                                               st_mode=value.st_mode | (0o020 if kind == 'writable-loader' else 0))
                    return value
                with patch.object(Path, 'stat', observe), self.assertRaises(ValueError):
                    inspect_archive(archive, sha256_file(archive), COMMIT, manifest['os'], 'amd64')

    def test_internal_parent_components_in_loader_references_are_resolved_inside_the_payload(self):
        files, manifest = payload(loader_relative=True)
        self.assertTrue(self.inspect(files, manifest)["valid"])

    def test_bundled_references_cannot_escape_or_traverse_missing_and_regular_components(self):
        for path in ("../outside", "/lib/libfixture.so", "missing/../lib/libfixture.so",
                     "bin/lurker/../../lib/libfixture.so", "lib//libfixture.so", "lib/libfixture.so/."):
            files, manifest = payload(loader_relative=True)
            manifest["native_dependencies"][0]["dependencies"][0]["path"] = path
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.inspect(files, manifest)

    def test_parent_components_follow_directory_symlinks_before_resolving_the_parent(self):
        files, manifest = payload(loader_relative=True)
        files["subdir/library.so"] = b"correct target after following the directory link"
        files["library.so"] = b"incorrect lexical normalization target"
        for name in ("subdir/library.so", "library.so"):
            manifest["files"][name] = {"sha256": hashlib.sha256(files[name]).hexdigest(), "executable": False}
        manifest["native_dependencies"][0]["dependencies"][0].update(
            path="alias/../library.so", sha256=hashlib.sha256(files["subdir/library.so"]).hexdigest())
        extra = []
        for name in ("subdir", "subdir/inner"):
            directory = tarfile.TarInfo("lurker/" + name)
            directory.type, directory.mode = tarfile.DIRTYPE, 0o755
            extra.append(directory)
        alias = tarfile.TarInfo("lurker/alias")
        alias.type, alias.linkname = tarfile.SYMTYPE, "subdir/inner"
        extra.append(alias)
        manifest["files"]["alias"] = {"symlink": alias.linkname}
        self.assertTrue(self.inspect(files, manifest, extra)["valid"])

    def test_changed_bytes_unlisted_payload_wrong_source_and_false_binary_provenance_fail(self):
        for mutation in ("bytes", "unlisted", "source", "provenance"):
            files, manifest = payload()
            if mutation == "bytes":
                files["bin/lurker"] += b"changed"
            elif mutation == "unlisted":
                files["unlisted"] = b"extra"
            elif mutation == "source":
                manifest["source_commit"] = "b" * 40
            else:
                name = "share/lurker/provenance/rust-binaries.json"
                import json
                rust = json.loads(files[name])
                rust["files"]["lurker"]["sha256"] = "0" * 64
                files[name] = json_bytes(rust)
                manifest["files"][name]["sha256"] = hashlib.sha256(files[name]).hexdigest()
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.inspect(files, manifest)

    def test_link_escape_hardlink_and_filesystem_driver_cannot_enter_application_payload(self):
        for kind in ("escape", "hardlink", "driver"):
            files, manifest = payload()
            extra = []
            if kind == "driver":
                files["libexec/lurker/backends/lurker-fs"] = b"external filesystem"
                manifest["files"]["libexec/lurker/backends/lurker-fs"] = {"sha256": hashlib.sha256(b"external filesystem").hexdigest(), "executable": False}
            else:
                entry = tarfile.TarInfo("lurker/lib/unsafe")
                entry.type = tarfile.SYMTYPE if kind == "escape" else tarfile.LNKTYPE
                entry.linkname = "../../../outside"
                extra.append(entry)
                manifest["files"]["lib/unsafe"] = {"symlink": entry.linkname}
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.inspect(files, manifest, extra)

    def test_selected_backend_without_its_private_engine_and_missing_dependency_inventory_fail(self):
        for mutation in ("private-engine", "native-records"):
            files, manifest = payload()
            if mutation == "private-engine":
                manifest["selected_backends"] = ["veracrypt"]
            else:
                manifest["native_dependencies"] = [{"file": "unrelated", "bundled": True, "dependencies": []}]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.inspect(files, manifest)

    def test_freebsd_cryfs_provenance_requires_empty_patches_and_matching_engine(self):
        files, manifest = payload()
        manifest.update(os="FreeBSD", architecture="amd64", selected_backends=["cryfs"])
        engine = "libexec/lurker/backends/cryfs"
        evidence = "share/lurker/provenance/cryfs.json"
        files[engine] = b"inert engine bytes"
        engine_sha = hashlib.sha256(files[engine]).hexdigest()
        manifest["files"][engine] = {"sha256": engine_sha, "executable": True}
        original = {"backend": "cryfs", "patches": {}, "sha256": engine_sha}

        def observe(provenance):
            files[evidence] = json_bytes(provenance)
            manifest["files"][evidence] = {"sha256": hashlib.sha256(files[evidence]).hexdigest(), "executable": False}
            archive = self.archive(files, manifest)
            return inspect_archive(archive, sha256_file(archive), COMMIT, "FreeBSD", "amd64")

        self.assertEqual(observe(original)["backend_evidence"], {"cryfs": {"patches": {}, "sha256": engine_sha}})
        folders = inputs("folders")
        control = folders["cryfs"]["rename_qualification"]
        baseline = {control["tests"]: folders["patch_sha256"][control["tests"]]}
        candidate = baseline | {control["candidate"]: folders["patch_sha256"][control["candidate"]]}
        for changes in ({"patches": baseline}, {"patches": candidate},
                        {"qualification_only": {"rename_variant": "candidate"}},
                        {"patches": {"altered.patch": "0"*64}}, {"patches": None}, {"sha256": "0"*64},
                        {"backend": "gocryptfs"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "FreeBSD CryFS provenance"):
                observe(original | changes)

    def test_invalid_stage_is_a_fixed_failed_observation_from_the_cli(self):
        files, manifest = payload()
        manifest["source_commit"] = "b" * 40
        path = self.archive(files, manifest)
        output = self.root / "result.json"
        code = main(["--archive", str(path), "--sha256", sha256_file(path), "--commit", COMMIT,
                     "--system", "Linux", "--architecture", "x86_64", "--output", str(output)])
        self.assertEqual(code, 1)
        self.assertIn('"valid": false', output.read_text())


if __name__ == "__main__":
    unittest.main()
