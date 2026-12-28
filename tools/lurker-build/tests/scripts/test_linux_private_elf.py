import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from lurker_build.common.scratch import scratch_root
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("linux_private_elf", Path(__file__).parents[2] / "src/backends/linux_private_elf.py")
elf = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(elf)


class PrivateElfTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lurker-elf-unit-", dir=scratch_root())
        self.root = Path(self.temporary.name)
        self.helper = self.root / "lurker-test"
        self.helper.write_bytes(b"not executed")

    def tearDown(self):
        self.temporary.cleanup()

    @staticmethod
    def info(needed=(), soname=(), search=(), machine="native"):
        return {"needed": list(needed), "soname": list(soname), "search": list(search), "machine": machine}

    def test_recursive_closure_keeps_host_abi_and_deduplicates(self):
        one, two = self.root / "libone.so.1", self.root / "libtwo.so.2"
        graph = {self.helper: self.info(["libone.so.1", "libc.so.6", "libresolv.so.2", "libstdc++.so.6"]),
                 one: self.info(["libtwo.so.2", "libc.so.6"], [one.name]),
                 two: self.info(["libone.so.1", "libgcc_s.so.1"], [two.name])}
        with mock.patch.object(elf, "elf_info", side_effect=graph.__getitem__), \
             mock.patch.object(elf, "system_library", side_effect=lambda name, machine: self.root / name) as resolver:
            self.assertEqual(elf.private_closure([self.helper]), {one.name: one, two.name: two})
        self.assertEqual(resolver.call_count, 2)

    def test_unsafe_producer_rpath_is_rejected_before_resolution(self):
        with mock.patch.object(elf, "elf_info", return_value=self.info(["libfake.so.1"], search=["/tmp/build-cache"])):
            with self.assertRaisesRegex(RuntimeError, "Unsafe/non-private"):
                elf.private_closure([self.helper])

    def test_fuse_and_its_transitive_host_dependencies_are_not_copied(self):
        zlib = self.root / "libz.so.1"
        graph = {self.helper: self.info(["libfuse3.so.4", zlib.name]),
                 zlib: self.info(["libc.so.6"], [zlib.name])}
        host = {}
        record = {"name": "libfuse3.so.4", "required_by": []}
        with mock.patch.object(elf, "elf_info", side_effect=graph.__getitem__), \
             mock.patch.object(elf, "host_library", return_value=record) as provider, \
             mock.patch.object(elf, "system_library", return_value=zlib) as private:
            self.assertEqual(elf.private_closure([self.helper], host), {zlib.name: zlib})
        provider.assert_called_once_with("libfuse3.so.4", "native")
        private.assert_called_once_with(zlib.name, "native")
        self.assertEqual(host["libfuse3.so.4"]["required_by"], [self.helper.name])

    def test_host_provider_keeps_alias_and_records_build_identity(self):
        alias = self.root / "libfuse3.so.4"
        provider = self.root / "libfuse3.so.3.18.3"
        provider.write_bytes(b"first administrator build")
        alias.symlink_to(provider.name)
        with mock.patch.object(elf, "library_alias", return_value=alias), \
             mock.patch.object(elf, "administrator_library", side_effect=lambda path: path.resolve()), \
             mock.patch.object(elf, "elf_info", return_value=self.info(soname=[alias.name])), \
             mock.patch.object(elf, "package_info", return_value={"name": "fuse3", "version": "3.18.3"}):
            first = elf.host_library(alias.name, "native")
            replacement = self.root / "libfuse3.so.3.18.4"
            replacement.write_bytes(b"compatible administrator update")
            alias.unlink(); alias.symlink_to(replacement.name)
            second = elf.host_library(alias.name, "native")
        self.assertEqual(first["path"], second["path"])
        self.assertEqual(first["soname"], second["soname"])
        self.assertNotEqual(first["build_sha256"], second["build_sha256"])
        self.assertEqual(second["build_resolved_path"], str(replacement))

    def test_host_fuse_requires_matching_machine_and_soname(self):
        for info in [self.info(soname=["libfuse3.so.4"], machine="foreign"),
                     self.info(soname=["libfuse3.so.3"])]:
            with self.subTest(info=info), \
                 mock.patch.object(elf, "library_alias", return_value=self.helper), \
                 mock.patch.object(elf, "administrator_library", return_value=self.helper), \
                 mock.patch.object(elf, "elf_info", return_value=info):
                with self.assertRaisesRegex(RuntimeError, "architecture/SONAME"):
                    elf.host_library("libfuse3.so.4", "native")

    def test_host_provider_cannot_traverse_user_writable_ancestors(self):
        library = self.root / "libfuse3.so.4"; library.write_bytes(b"not executed")
        alias = self.root / "alias"; alias.symlink_to(library)
        with self.assertRaisesRegex(RuntimeError, "administrator-controlled"):
            elf.administrator_library(alias)

    def test_mixed_architectures_are_rejected(self):
        library = self.root / "libfake.so.1"
        with mock.patch.object(elf, "elf_info", side_effect=[self.info([library.name]), self.info(machine="foreign")]), \
             mock.patch.object(elf, "system_library", return_value=library):
            with self.assertRaisesRegex(RuntimeError, "Mixed ELF architectures"):
                elf.private_closure([self.helper])

    def test_private_copies_skip_cpu_specific_libraries_and_aliases(self):
        generic = self.root / "libz.so.1"
        tuned = self.root / "glibc-hwcaps/x86-64-v3/libz.so.1.2.13"
        tuned.parent.mkdir(parents=True)
        tuned.touch()
        generic.touch()
        alias = self.root / "alias"
        alias.symlink_to(tuned)
        candidates = [tuned, alias, generic]
        with mock.patch.object(elf, "native_library_candidates", return_value=candidates), \
             mock.patch.object(elf, "elf_info", return_value=self.info(soname=[generic.name])):
            self.assertEqual(elf.library_alias(generic.name, "native"), tuned)
            self.assertEqual(elf.system_library(generic.name, "native"), generic.resolve())
            generic.unlink()
            with self.assertRaisesRegex(RuntimeError, "Cannot resolve"):
                elf.system_library(generic.name, "native")

    def test_no_soname_abi_aliases(self):
        requested = self.root / "libfuse3.so.3"
        requested.write_bytes(b"not executed")
        with mock.patch.object(elf, "native_library_candidates", return_value=iter([requested])), \
             mock.patch.object(elf, "elf_info", return_value=self.info(soname=["libfuse3.so.4"])):
            with self.assertRaisesRegex(RuntimeError, "SONAME differs"):
                elf.system_library(requested.name, "native")

    def test_unresolved_dependency_is_not_silently_omitted(self):
        with mock.patch.object(elf, "LIBRARY_DIRS", [str(self.root)]):
            with self.assertRaisesRegex(RuntimeError, "Cannot resolve"):
                elf.system_library("libnot-installed.so.1", "native")

    def test_absolute_needed_paths_are_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "Invalid dependency"):
            elf.system_library("/tmp/libfake.so", "native")

    def test_glibc_cannot_be_injected_into_private_manifest(self):
        fake = self.root / "libc.so.6"; fake.write_bytes(b"not executed")
        with mock.patch.object(elf, "private_closure", return_value={"libc.so.6": fake}), \
             mock.patch.object(elf, "patcher", return_value=(Path("/not/executed"), {})):
            with self.assertRaisesRegex(RuntimeError, "Forbidden glibc"):
                elf.bundle(self.root, [self.helper.name], self.root / "cache")
        self.assertFalse((self.root / "lib/libc.so.6").exists())

    def test_fuse_cannot_be_injected_into_private_manifest(self):
        fake = self.root / "libfuse3.so.4"; fake.write_bytes(b"not executed")
        with mock.patch.object(elf, "private_closure", return_value={fake.name: fake}), \
             mock.patch.object(elf, "patcher", return_value=(Path("/not/executed"), {})):
            with self.assertRaisesRegex(RuntimeError, "FUSE must remain a host"):
                elf.bundle(self.root, [self.helper.name], self.root / "cache")
        self.assertFalse((self.root / "lib/libfuse3.so.4").exists())

    def test_missing_license_is_a_hard_failure(self):
        package = {"name": "lurker-unit-package-with-no-notices", "version": "1", "licenses": "UnprovidedLicense"}
        with self.assertRaisesRegex(RuntimeError, "notices are missing"):
            elf.library_notices(package, self.root)

    def test_fedora_zlib_notice_requires_matching_source_rpm_license_and_owner(self):
        source = "zlib-ng-2.3.3-6.fc45.src.rpm"
        fields = f"zlib-ng-compat\n2.3.3-6.fc45\nZlib\n(url)\nx86_64\n{source}\n"
        with mock.patch.object(shutil, "which", side_effect=lambda name: name == "rpm"), \
             mock.patch.object(elf, "output", return_value=fields) as query:
            package = elf.package_info(self.helper)
            self.assertEqual(query.call_args.args[0][-1], self.helper.resolve())
        donor = "\t".join(("zlib-ng", package["version"], source, "Zlib", "x86_64"))
        other = donor.replace("x86_64", "i686")
        path = Path("/usr/share/licenses/zlib-ng/LICENSE.md")
        payloads = (
            (donor, donor, True),
            (donor, other + "\n" + donor, True),
            (donor, other, False),
            (donor.replace(source, "foreign.src.rpm"), donor, False),
            (donor.replace("Zlib", "MIT"), donor, False),
            (donor, donor.replace("zlib-ng\t", "zlib-ng-compat\t"), False),
        )
        self.assertEqual(elf.rpm_zlib_notices(package | {"source_rpm": "foreign.src.rpm"}), {})
        for sibling, file_owner, accepted in payloads:
            with self.subTest(sibling=sibling, file_owner=file_owner), \
                 mock.patch.object(elf, "output", side_effect=[sibling, str(path) + "\n", file_owner]) as rpm, \
                 mock.patch.object(Path, "is_file", return_value=True), \
                 mock.patch.object(Path, "is_symlink", return_value=False), \
                 mock.patch.object(Path, "resolve", autospec=True, side_effect=lambda path, strict: path):
                notices = elf.rpm_zlib_notices(package)
                self.assertEqual(bool(notices), accepted)
                if accepted:
                    for call in rpm.call_args_list[:2]:
                        self.assertEqual(call.args[0][-1], "zlib-ng.x86_64")
                    self.assertEqual(notices[path]["source_rpm"], source)
                    self.assertEqual(notices[path]["name"], "zlib-ng")

    def test_rpm_family_notice_records_its_actual_package_and_unchanged_text(self):
        package = {"manager": "rpm", "name": "zlib-ng-compat", "version": "2.3.3-6.fc45",
                   "licenses": "TestZlibLicense"}
        notice = self.root / "LICENSE.md"
        notice.write_bytes(b"Original RPM copyright\n")
        donor = {"name": "zlib-ng", "version": "2.3.3-6.fc45", "source_rpm": "zlib-ng-2.3.3-6.fc45.src.rpm",
                 "licenses": "TestZlibLicense"}
        with mock.patch.object(elf, "rpm_zlib_notices", return_value={notice: donor}):
            files = elf.library_notices(package, self.root)
        self.assertEqual((self.root / files[0]).read_bytes(), notice.read_bytes())
        recorded = json.loads((self.root / files[1]).read_text())
        self.assertEqual(recorded["package"], package)
        self.assertEqual(recorded["notice_sources"][0]["notice_package"], donor)

    def test_bad_download_does_not_poison_the_release_cache(self):
        with mock.patch.object(elf.urllib.request, "urlopen", return_value=io.BytesIO(b"invalid archive")):
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                elf.patcher(self.root)
        self.assertFalse(list(self.root.rglob("source.tar.bz2")))

    def test_mutated_bootstrap_archive_is_rejected(self):
        cache = self.root / f"patchelf-{elf.PATCHELF_VERSION}"; cache.mkdir()
        (cache / "source.tar.bz2").write_bytes(b"invalid archive")
        with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            elf.patcher(self.root, offline=True)

    def test_changed_cached_bootstrap_binary_is_rejected(self):
        cache = self.root / f"patchelf-{elf.PATCHELF_VERSION}"; (cache / "source/src").mkdir(parents=True)
        (cache / "source.tar.bz2").write_bytes(b"archive checked by mock")
        (cache / "source/src/patchelf").write_bytes(b"changed cached tool")
        (cache / "build.json").write_text(json.dumps({"archive_url": elf.PATCHELF_URL,
                                                     "archive_sha256": elf.PATCHELF_SHA256, "binary_sha256": "original"}))
        with mock.patch.object(elf, "digest", side_effect=lambda p: elf.PATCHELF_SHA256 if Path(p).name == "source.tar.bz2" else "changed"):
            with self.assertRaisesRegex(RuntimeError, "differs from its receipt"):
                elf.patcher(self.root, offline=True)

    def test_symlink_helpers_are_rejected(self):
        link = self.root / "helper-link"; link.symlink_to(self.helper)
        with self.assertRaisesRegex(RuntimeError, "Unsafe/missing helper"):
            elf.bundle(self.root, [link.name], self.root / "cache")

    @unittest.skipIf(sys.platform == "darwin", "requires a native ELF compiler and linker")
    @unittest.skipUnless(shutil.which("cc") and shutil.which("readelf"), "ELF build metadata tools unavailable")
    def test_real_native_elf_soname_is_read_without_executing_payload(self):
        source = self.root / "example.c"; source.write_text("int example(void) { return 42; }\n")
        library = self.root / "libexample.so.1"
        subprocess.run(["cc", "-shared", "-fPIC", "-nostdlib", "-Wl,-soname,libexample.so.1",
                        "-Wl,-rpath,$ORIGIN/fixture-libs", str(source), "-o", str(library)],
                       check=True, capture_output=True)
        info = elf.elf_info(library)
        self.assertEqual(info["soname"], [library.name])
        self.assertEqual(info["needed"], [])
        self.assertIn("$ORIGIN/fixture-libs", [path for entry in info["search"] for path in entry.split(":")])


if __name__ == "__main__":
    unittest.main()
