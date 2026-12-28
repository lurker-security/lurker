"""Packaging policy and path tests; no payloads or encryption tools execute."""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
from pathlib import Path
import stat
import tarfile
import tempfile
from lurker_build.common.scratch import scratch_root
import unittest
import zipfile
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[2] / "src/packaging/stage-unix.py"
spec = importlib.util.spec_from_file_location("unix_stager", SCRIPT)
stager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stager)


class PackagingPolicy(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lurker-stage-test-", dir=scratch_root())
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def test_external_symlink_is_rejected_before_copy(self):
        source = self.root / "source"
        source.mkdir()
        secret = self.root / "private"
        secret.write_text("must not package")
        (source / "escape").symlink_to(secret)
        with self.assertRaisesRegex(ValueError, "external source symlink"):
            stager.copy_tree(source, self.root / "output")
        self.assertFalse((self.root / "output").exists())

    def test_symlinked_root_is_rejected(self):
        actual = self.root / "actual"
        actual.mkdir()
        link = self.root / "link"
        link.symlink_to(actual, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "real directory"):
            stager.safe_root(link)

    def test_internal_absolute_java_link_becomes_relative_and_preserves_tree(self):
        source = self.root / "java"
        (source / "runtime/lib").mkdir(parents=True)
        (source / "runtime/lib/jvm.so").write_bytes(b"library")
        (source / "runtime/lib/server.so").symlink_to(source / "runtime/lib/jvm.so")
        destination = self.root / "copy"
        stager.copy_tree(source, destination)
        link = destination / "runtime/lib/server.so"
        self.assertEqual("jvm.so", os.readlink(link))
        self.assertEqual(b"library", link.read_bytes())
        self.assertEqual(0o644, stat.S_IMODE((destination / "runtime/lib/jvm.so").stat().st_mode))

    def test_fuse_implementation_libraries_remain_host_prerequisites(self):
        for name in ("libfuse.so.2", "libfuse3.so.3.17", "librefuse.so.2", "libpuffs.so.2"):
            directory = self.root / name
            directory.mkdir()
            (directory / name).write_bytes(b"fixture never executed")
            with self.subTest(name=name), mock.patch.object(stager.shutil, "which", return_value="/trusted/tool"), mock.patch.object(stager.subprocess, "run", return_value=mock.Mock(stdout="")):
                with self.assertRaisesRegex(ValueError, "host prerequisite"):
                    stager.audit_dependencies(directory)
        disguised = self.root / "renamed"
        disguised.mkdir()
        (disguised / "innocent.so").write_bytes(b"fixture never executed")
        info = {"soname": ["libfuse.so.2"], "needed": [], "search": [], "interpreters": []}
        with mock.patch.object(stager.shutil, "which", return_value="/trusted/tool"), mock.patch.object(stager.subprocess, "run", return_value=mock.Mock(stdout="")), mock.patch.object(stager, "elf_info", return_value=info):
            with self.assertRaisesRegex(ValueError, "under another filename"):
                stager.audit_dependencies(disguised)
            info["soname"] = ["libindependentcrypto.so.1"]
            self.assertEqual(1, len(stager.audit_dependencies(disguised)))
        embedded = self.root / "embedded"
        embedded.mkdir()
        with zipfile.ZipFile(embedded / "runtime.jar", "w") as jar:
            jar.writestr("native/libfuse3.so.3", b"fixture never executed")
        with mock.patch.object(stager.shutil, "which", return_value="/trusted/tool"), mock.patch.object(stager.subprocess, "run", return_value=mock.Mock(stdout="")), mock.patch.object(stager, "elf_info", return_value=None):
            with self.assertRaisesRegex(ValueError, "inside a JAR"):
                stager.audit_dependencies(embedded)

    def test_netbsd_cryfs_requires_base_refuse_linkage_and_api29_entrypoint(self):
        manifest = {"native_build": {"fuse_provider": "NetBSD base ReFUSE", "fuse_api": 29,
                                      "fuse_entrypoint": "__fuse_main"}}
        info = {"needed": ["librefuse.so.2", "libpuffs.so.2", "libutil.so.7"]}
        with mock.patch.object(stager.shutil, "which", side_effect=lambda name: "/trusted/" + name), mock.patch.object(stager, "elf_info", return_value=info), mock.patch.object(stager.subprocess, "check_output", return_value=" U __fuse_main\n") as symbols:
            stager.verify_netbsd_cryfs(self.root, manifest)
            manifest["native_build"]["fuse_api"] = 26
            with self.assertRaisesRegex(ValueError, "ReFUSE API29"):
                stager.verify_netbsd_cryfs(self.root, manifest)
            manifest["native_build"]["fuse_api"] = 29
            info["needed"].append("libfuse.so.2")
            with self.assertRaisesRegex(ValueError, "without pkgsrc FUSE"):
                stager.verify_netbsd_cryfs(self.root, manifest)
            info["needed"].pop()
            symbols.return_value = " U fuse_main_real_v26\n"
            with self.assertRaisesRegex(ValueError, "incompatible FUSE entry"):
                stager.verify_netbsd_cryfs(self.root, manifest)

    def test_traversal_and_absolute_manifest_paths_are_rejected(self):
        for name in ("../private", "/etc/passwd", "safe/../../private"):
            with self.assertRaisesRegex(ValueError, "unsafe relative path"):
                stager.verify_files(self.root, {name: {"sha256": "bad"}})

    def test_fifo_and_setuid_payloads_are_rejected(self):
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, "special file"):
            list(stager.entries(self.root))
        fifo.unlink()
        path = self.root / "setuid"
        path.write_text("payload")
        path.chmod(0o4755)
        with self.assertRaisesRegex(ValueError, "setuid"):
            list(stager.entries(self.root))

    def test_wrong_os_and_architecture_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "OS/architecture"):
            stager.verify_platform({"os": "NotThisOS", "architecture": "unknown"})

    def test_checksum_mutation_is_rejected(self):
        payload = self.root / "payload"
        payload.write_bytes(b"original")
        expected = {"payload": {"sha256": stager.digest(payload)}}
        stager.verify_files(self.root, expected)
        payload.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum"):
            stager.verify_files(self.root, expected)

    def test_missing_runtime_does_not_count_as_success(self):
        source = mock.Mock()
        source.commit = "a" * 40
        args = argparse.Namespace(source_root=self.root, source_commit=source.commit, source_manifest=None,
                                  select=["gocryptfs"], backend=[])
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"):
            with self.assertRaisesRegex(ValueError, "runtime missing"):
                stager.stage(args)

    def test_backend_os_pair_must_be_approved(self):
        source = mock.Mock()
        args = argparse.Namespace(source_root=self.root, source_commit="a" * 40, source_manifest=None,
                                  select=["geli"], backend=[])
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"):
            with self.assertRaisesRegex(ValueError, "outside approved scope"):
                stager.stage(args)

    def test_softraid_staging_rejects_other_unix_targets_before_output(self):
        source = mock.Mock()
        args = argparse.Namespace(source_root=self.root, source_commit="a" * 40, source_manifest=None,
                                  select=["softraid"], backend=[], output=self.root / "package")
        for system in ("Linux", "FreeBSD", "DragonFly", "NetBSD"):
            with self.subTest(system=system):
                with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value=system):
                    with self.assertRaisesRegex(ValueError, "outside approved scope: softraid/" + system):
                        stager.stage(args)
                self.assertFalse(args.output.exists())

    def test_unresolved_library_and_developer_rpath_fail_closed(self):
        binary = self.root / "binary"
        binary.write_bytes(b"not executed")
        for info, message in (({"needed": ["liblurker-impossible.so.999"], "search": [], "interpreters": []}, "unresolved"),
                              ({"needed": [], "search": ["/home/developer/lib"], "interpreters": []}, "untrusted")):
            with mock.patch.object(stager, "elf_info", return_value=info):
                with self.assertRaisesRegex(ValueError, message):
                    stager.audit_dependencies(self.root)

    def test_symbol_versions_are_separated_by_provider_and_definition(self):
        text = """Version symbols section '.gnu.version' contains 3 entries:
  000: 2 (GLIBC_999.0)
Version definition section '.gnu.version_d' contains 2 entries:
  000000: Rev: 1 Flags: BASE Index: 1 Cnt: 1 Name: libexample.so.1
  0x001c: Rev: 1 Flags: none Index: 2 Cnt: 1 Name: EXAMPLE_1.0
Version needs section '.gnu.version_r' contains 2 entries:
  000000: Version: 1 File: libc.so.6 Cnt: 1
  0x0010: Name: GLIBC_2.38 Flags: none Version: 3
  0x0020: Version: 1 File: libstdc++.so.6 Cnt: 2
  0x0030: Name: GLIBCXX_3.4.26 Flags: none Version: 4
  0x0040: Name: CXXABI_1.3.9 Flags: none Version: 5
"""
        needs, definitions = stager.parse_elf_versions(text)
        self.assertEqual({"libc.so.6": ["GLIBC_2.38"], "libstdc++.so.6": ["CXXABI_1.3.9", "GLIBCXX_3.4.26"]}, needs)
        self.assertEqual(["EXAMPLE_1.0", "libexample.so.1"], definitions)

    def test_matching_soname_with_missing_symbol_version_is_rejected(self):
        binary = self.root / "binary"
        library = self.root / "libexample.so.1"
        binary.write_bytes(b"not executed")
        library.write_bytes(b"not executed")
        def inspect(path, _):
            return {"needed": [library.name] if path == binary else [], "search": ["$ORIGIN"],
                    "interpreters": [], "version_needs": {library.name: ["EXAMPLE_2.0"]} if path == binary else {},
                    "version_definitions": ["EXAMPLE_1.0"] if path == library else []}
        with mock.patch.object(stager, "elf_info", side_effect=inspect):
            with self.assertRaisesRegex(ValueError, "lacks required symbol versions: EXAMPLE_2.0"):
                stager.audit_dependencies(self.root)
        def compatible(path, tool):
            info = inspect(path, tool)
            if path == library:
                info["version_definitions"].append("EXAMPLE_2.0")
            return info
        with mock.patch.object(stager, "elf_info", side_effect=compatible):
            records = stager.audit_dependencies(self.root)
        record = next(item for item in records if item["file"] == "binary")
        self.assertEqual(["EXAMPLE_2.0"], record["dependencies"][0]["required_versions"])

    def test_glibc_cannot_be_hidden_in_packaged_library_by_renaming(self):
        path = self.root / "innocent-name.so"
        path.write_bytes(b"not executed")
        info = {"needed": [], "search": [], "interpreters": [], "soname": ["libc.so.6"]}
        with mock.patch.object(stager, "elf_info", return_value=info), mock.patch.object(stager.platform, "system", return_value="Linux"):
            with self.assertRaisesRegex(ValueError, "glibc/system loader cannot be bundled"):
                stager.audit_dependencies(self.root)

    @unittest.skipIf(stager.platform.system() == "Darwin", "requires a native ELF executable")
    def test_real_elf_dependency_audit_executes_metadata_tools_only(self):
        binary = self.root / "never-execute-payload"
        # OpenBSD /bin/sh is a static PIE; the installed SSH client exercises dependencies.
        shutil.copyfile(shutil.which("ssh") or "/bin/sh", binary)
        original_run = stager.subprocess.run
        def metadata_only(argv, **kwargs):
            self.assertIn(Path(argv[0]).name, {"readelf", "llvm-readelf", "ldconfig"})
            return original_run(argv, **kwargs)
        with mock.patch.object(stager.subprocess, "run", side_effect=metadata_only):
            records = stager.audit_dependencies(self.root)
        self.assertTrue(records)
        self.assertTrue(any(item["bundled"] for item in records))
        self.assertTrue(any(not dependency["bundled"] for item in records for dependency in item["dependencies"]))

    def test_fuse_dependencies_distinguish_cryfs2_and_cryptomator3(self):
        self.assertEqual(["fusermount"], stager.TOOLS["Linux"]["cryfs"])
        self.assertEqual(["fusermount3"], stager.TOOLS["Linux"]["cryptomator"])
        self.assertEqual([["fusermount3", "fusermount"]], stager.TOOLS["Linux"]["gocryptfs"])
        self.assertEqual(["mount_fusefs"], stager.TOOLS["FreeBSD"]["gocryptfs"])
        self.assertIn("FreeBSD", stager.ALLOW["cryfs"])
        self.assertEqual(["mount_fusefs", "umount"], stager.TOOLS["FreeBSD"]["cryfs"])

    def test_folder_targets_use_go_or_native_target_not_build_host(self):
        with mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.platform, "machine", return_value="x86_64"):
            stager.verify_platform({"target": {"GOOS": "linux", "GOARCH": "amd64"}, "build_platform": "Other-build-host"})
            stager.verify_platform({"target": {"os": "Linux", "machine": "x86_64"}, "build_platform": "Other-build-host"})
            with self.assertRaisesRegex(ValueError, "OS/architecture"):
                stager.verify_platform({"target": {"GOOS": "freebsd", "GOARCH": "amd64"}, "build_platform": "Linux"})
        with mock.patch.object(stager.platform, "system", return_value="FreeBSD"), mock.patch.object(stager.platform, "machine", return_value="amd64"):
            stager.verify_platform({"target": {"GOOS": "freebsd", "GOARCH": "amd64"}, "build_platform": "Linux"})
            with self.assertRaisesRegex(ValueError, "OS/architecture"):
                stager.verify_platform({"target": {"GOOS": "dragonfly", "GOARCH": "amd64"}})
        with mock.patch.object(stager.platform, "system", return_value="DragonFly"), mock.patch.object(stager.platform, "machine", return_value="x86_64"):
            stager.verify_platform({"target": {"GOOS": "dragonfly", "GOARCH": "amd64"}})

    @staticmethod
    def verify_folder_patches(kind, manifest, source):
        stager.folders.verify_patches(source.dependency("folders"), kind, stager.platform.system(), manifest, source.read)

    def test_retained_cryfs_must_match_the_selected_source_tree_and_lock(self):
        source = lambda path: (stager.ROOT / path).read_bytes()
        data = json.loads(source(stager.DIRECTORY + "/folders.json"))
        spec = data["cryfs"]
        lock = hashlib.sha256(source("lurker/native/folder/cryfs/conan.lock")).hexdigest()
        artifact = {"source": spec["url"], "revision": spec["revision"], "tree": spec["tree"],
                    "patches": {p: data["patch_sha256"][p] for p in spec["patches"]["Linux"]},
                    "conan": data["conan"], "dependencies": {"conan.lock": lock}, "license_files": {"conan.lock": lock}}
        stager.folders.verify_source(data, "cryfs", "Linux", artifact, source)
        for changed in ({"tree": "old"}, {"conan": "old"}, {"dependencies": {}}, {"license_files": {}}):
            with self.assertRaises(ValueError):
                stager.folders.verify_source(data, "cryfs", "Linux", artifact | changed, source)

    def test_folder_durability_patch_provenance_rejects_stale_or_missing_patch(self):
        import hashlib
        name = "native/folder/cryfs/fsyncdir.patch"
        source = mock.Mock()
        source.read.return_value = b"final durability patch"
        correct = {"patches": {name: hashlib.sha256(source.read.return_value).hexdigest()}}
        source.dependency.return_value = {"cryfs": {"patches": {stager.platform.system(): [name]}},
                                          "gocryptfs": {"patches": {}}, "patch_sha256": correct["patches"]}
        self.verify_folder_patches("cryfs", correct, source)
        for stale in ({}, {"patches": {}}, {"patches": {name: "old-patch-sha256"}}):
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("cryfs", stale, source)
        with mock.patch.object(stager.platform, "system", return_value="Linux"):
            self.verify_folder_patches("gocryptfs", {}, source)
            self.verify_folder_patches("gocryptfs", {"patches": {}}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("gocryptfs", correct, source)

    def test_dragonfly_go_requires_both_reviewed_patches_and_its_native_tool(self):
        source = mock.Mock()
        source.dependency.return_value = json.loads((stager.ROOT / stager.DIRECTORY / "folders.json").read_bytes())
        source.read.side_effect = lambda name: (stager.ROOT / name).read_bytes()
        paths = ["native/folder/gocryptfs/dragonfly/gocryptfs.patch", "native/folder/gocryptfs/dragonfly/go-fuse.patch"]
        hashes = {name: stager.digest(stager.ROOT / "lurker" / name) for name in paths}
        with mock.patch.object(stager.platform, "system", return_value="DragonFly"):
            self.assertEqual(stager.backend_entries("gocryptfs"), ["gocryptfs", "lurker-dragonfly-native"])
            self.verify_folder_patches("gocryptfs", {"patches": hashes}, source)
            for missing in paths:
                with self.assertRaisesRegex(ValueError, "patch provenance"):
                    self.verify_folder_patches("gocryptfs", {"patches": {n: h for n, h in hashes.items() if n != missing}}, source)
        for system in ["Linux", "FreeBSD"]:
            with mock.patch.object(stager.platform, "system", return_value=system):
                self.assertEqual(stager.backend_entries("gocryptfs"), ["gocryptfs"])
        binary = self.root / "lurker-dragonfly-native"
        binary.write_bytes(b"native tool fixture")
        binding = "native/folder/gocryptfs/dragonfly/native.c"
        manifest = {"native_mount_adapter": {"name": binary.name, "source": binding,
                    "source_sha256": stager.digest(stager.ROOT / "lurker" / binding), "sha256": stager.digest(binary)},
                    "go_fuse_module": {"path": "github.com/hanwen/go-fuse/v2", "version": source.dependency("folders")["go_fuse"]["version"], "sum": "h1:" + "a" * 43 + "="}}
        stager.verify_dragonfly_gocryptfs(self.root, manifest, source)
        for field in ["name", "source", "source_sha256", "sha256"]:
            changed = json.loads(json.dumps(manifest)); changed["native_mount_adapter"][field] = "stale"
            with self.assertRaisesRegex(ValueError, "native mount tool provenance"):
                stager.verify_dragonfly_gocryptfs(self.root, changed, source)
        for field in ["path", "version", "sum"]:
            changed = json.loads(json.dumps(manifest)); changed["go_fuse_module"][field] = "stale"
            with self.assertRaisesRegex(ValueError, "Go-FUSE module provenance"):
                stager.verify_dragonfly_gocryptfs(self.root, changed, source)
        binary.write_bytes(b"modified native tool")
        with self.assertRaisesRegex(ValueError, "native mount tool provenance"):
            stager.verify_dragonfly_gocryptfs(self.root, manifest, source)

    def test_dragonfly_cryfs_requires_upstream_allocator_and_the_shared_native_tool(self):
        binary = self.root / "lurker-dragonfly-native"
        binary.write_bytes(b"native tool fixture")
        binding = "native/folder/gocryptfs/dragonfly/native.c"
        source = mock.Mock()
        source.read.side_effect = lambda name: (stager.ROOT / name).read_bytes()
        manifest = {"native_mount_adapter": {"name": binary.name, "source": binding,
                    "source_sha256": stager.digest(stager.ROOT / "lurker" / binding), "sha256": stager.digest(binary)},
                    "runtime": {"privilege": "root", "source_kind": "directory", "allocator": "upstream"}}
        with mock.patch.object(stager.platform, "system", return_value="DragonFly"):
            self.assertEqual(stager.backend_entries("cryfs"), ["cryfs", "lurker-dragonfly-native"])
        stager.verify_dragonfly_cryfs(self.root, manifest, source)
        for field, value in [("privilege", "user"), ("allocator", "custom"), ("source_kind", "file")]:
            changed = json.loads(json.dumps(manifest))
            changed["runtime"][field] = value
            with self.assertRaisesRegex(ValueError, "upstream allocator"):
                stager.verify_dragonfly_cryfs(self.root, changed, source)
        binary.write_bytes(b"different native tool")
        with self.assertRaisesRegex(ValueError, "native mount tool provenance"):
            stager.verify_dragonfly_cryfs(self.root, manifest, source)

    def test_qualification_builds_cannot_enter_a_bsd_release(self):
        source = mock.Mock()
        release = json.loads((stager.ROOT / stager.DIRECTORY / "folders.json").read_bytes())
        source.dependency.return_value = release
        source.read.side_effect = lambda name: (stager.ROOT / name).read_bytes()
        for system in ("FreeBSD", "NetBSD"):
            with self.subTest(system=system), mock.patch.object(stager.platform, "system", return_value=system):
                patches = {path: release["patch_sha256"][path]
                           for path in release["cryfs"]["patches"].get(system, [])}
                with self.assertRaisesRegex(ValueError, "qualification-only"):
                    self.verify_folder_patches("cryfs", {"patches": patches, "qualification_only": {}}, source)
                for name in ("tests", "candidate"):
                    path = release["cryfs"]["rename_qualification"][name]
                    patches[path] = release["patch_sha256"][path]
                    with self.assertRaisesRegex(ValueError, "patch provenance"):
                        self.verify_folder_patches("cryfs", {"patches": patches}, source)

    def test_platform_publication_patches_do_not_change_freebsd_inputs(self):
        source = mock.Mock()
        source.dependency.return_value = json.loads((stager.ROOT / stager.DIRECTORY / "folders.json").read_bytes())
        source.read.side_effect = lambda name: (stager.ROOT / name).read_bytes()
        common = "native/folder/cryfs/fsyncdir.patch"
        local = "native/folder/cryfs/linux-localstate.patch"
        publication = "native/folder/cryfs/linux-exclusive-publication.patch"
        hashes = {name: stager.digest(stager.ROOT / "lurker" / name) for name in (common, local, publication)}
        with mock.patch.object(stager.platform, "system", return_value="Linux"):
            self.verify_folder_patches("cryfs", {"patches": hashes}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("cryfs", {"patches": {name: hashes[name] for name in (common, local)}}, source)
        mac = [common, "native/macos/cryfs-fuse-t.patch", "native/folder/cryfs/macos-exclusive-publication.patch"]
        mac_hashes = {name: stager.digest(stager.ROOT / "lurker" / name) for name in mac}
        with mock.patch.object(stager.platform, "system", return_value="Darwin"):
            self.verify_folder_patches("cryfs", {"patches": mac_hashes}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("cryfs", {"patches": {name: mac_hashes[name] for name in mac[:-1]}}, source)
        with mock.patch.object(stager.platform, "system", return_value="FreeBSD"):
            self.verify_folder_patches("cryfs", {"patches": {}}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("cryfs", {"patches": {common: hashes[common]}}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("cryfs", {"patches": hashes}, source)
        netbsd = [common, "native/folder/cryfs/netbsd-platform.patch"]
        netbsd_hashes = {name: stager.digest(stager.ROOT / "lurker" / name) for name in netbsd}
        with mock.patch.object(stager.platform, "system", return_value="NetBSD"):
            self.verify_folder_patches("cryfs", {"patches": netbsd_hashes}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("cryfs", {"patches": {common: hashes[common]}}, source)
        openbsd = [common, "native/folder/cryfs/openbsd-platform.patch"]
        openbsd_hashes = {name: stager.digest(stager.ROOT / "lurker" / name) for name in openbsd}
        with mock.patch.object(stager.platform, "system", return_value="OpenBSD"):
            self.verify_folder_patches("cryfs", {"patches": openbsd_hashes}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("cryfs", {"patches": {common: hashes[common]}}, source)


    def test_freebsd_gocryptfs_requires_its_platform_patch(self):
        name = "native/folder/gocryptfs/freebsd-futimes.patch"
        patch = stager.ROOT / "lurker" / name
        source = mock.Mock()
        source.dependency.return_value = json.loads((stager.ROOT / stager.DIRECTORY / "folders.json").read_bytes())
        source.read.return_value = patch.read_bytes()
        patched = {"patches": {name: stager.digest(patch)}}
        with mock.patch.object(stager.platform, "system", return_value="FreeBSD"):
            self.verify_folder_patches("gocryptfs", patched, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("gocryptfs", {}, source)
        with mock.patch.object(stager.platform, "system", return_value="Linux"):
            self.verify_folder_patches("gocryptfs", {}, source)
            with self.assertRaisesRegex(ValueError, "patch provenance"):
                self.verify_folder_patches("gocryptfs", patched, source)

    def test_bsd_patch_identity_binds_both_patches_to_exact_source_bytes(self):
        import hashlib
        patches = {"native/shared/veracrypt/utf8-console.patch": b"shared utf8 patch",
                   "native/shared/bsd-veracrypt/auxiliary-path.patch": b"bsd auxiliary patch"}
        source = mock.Mock()
        source.read.side_effect = lambda name: patches[name.removeprefix("lurker/")]
        source.dependency.return_value = {"patch_series": {"FreeBSD": list(patches)},
                                          "patches": {k: hashlib.sha256(v).hexdigest() for k, v in patches.items()}}
        manifest = {"platform": "FreeBSD", "patches": [{"path": name, "sha256": hashlib.sha256(data).hexdigest()} for name, data in patches.items()]}
        stager.verify_bsd_patches(manifest, source)
        for absent in ([], manifest["patches"][:1], manifest["patches"][1:]):
            with self.assertRaisesRegex(ValueError, "artifact patch provenance"):
                stager.verify_bsd_patches({"platform": "FreeBSD", "patches": absent}, source)
        for name in list(patches):
            original = patches[name]
            patches[name] = b"changed patch"
            with self.assertRaisesRegex(ValueError, "reviewed digest"):
                stager.verify_bsd_patches(manifest, source)
            patches[name] = original

    def test_bsd_patches_require_the_platform_specific_patches(self):
        source = mock.Mock()
        source.read.side_effect = lambda name: (stager.ROOT / name).read_bytes()
        release = stager.Source.dependency(source, "veracrypt")
        source.dependency.return_value = release
        for system, other in (("FreeBSD", "OpenBSD"), ("OpenBSD", "FreeBSD")):
            with self.subTest(platform=system):
                def series(name):
                    return [{"path": p, "sha256": release["patches"][p]} for p in release["patch_series"][name]]
                patches = series(system)
                stager.verify_bsd_patches({"platform": system, "patches": patches}, source)
                for invalid in (patches[:-1], series(other), patches[::-1]):
                    with self.assertRaisesRegex(ValueError, "artifact patch provenance"):
                        stager.verify_bsd_patches({"platform": system, "patches": invalid}, source)

    def test_private_jvm_preload_requires_qualified_loader_anchors(self):
        runtime = self.root / "libexec/lurker/backends/cryptomator/runtime"
        for name in ("bin/java", "lib/libjli.so", "lib/server/libjvm.so", "lib/libjava.so"):
            path = runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"\x7fELFfixture")
        manifest = {"backend": "cryptomator", "protocol": 1, "os": stager.platform.system(),
                    "architecture": stager.platform.machine()}
        (runtime.parent / "manifest.json").write_text(json.dumps(manifest))
        (runtime / "lib/jvm.cfg").write_text("-server KNOWN\n-client IGNORE\n")
        with mock.patch.object(stager, "elf_info", return_value={"soname": ["libjvm.so"]}):
            self.assertEqual(runtime / "lib/server/libjvm.so", stager.private_jre_preload(runtime / "lib/libjava.so", "libjvm.so", self.root, "readelf"))
            self.assertIsNone(stager.private_jre_preload(self.root / "other/libjava.so", "libjvm.so", self.root, "readelf"))
            self.assertIsNone(stager.private_jre_preload(runtime / "lib/libjava.so", "arbitrary.so", self.root, "readelf"))
            (runtime / "lib/jvm.cfg").unlink()
            with self.assertRaisesRegex(ValueError, "server JVM loader path"):
                stager.private_jre_preload(runtime / "lib/libjava.so", "libjvm.so", self.root, "readelf")

    def _static_wx(self):
        source = mock.Mock()
        constants = {"VERSION": "3.2.8.1", "URL": "https://example.test/pinned-wx.tar.bz2", "SHA256": "a" * 64,
                     "FLAGS": ("--disable-shared", "--disable-secretstore"), "LICENSES": ("docs/licence.txt", "3rdparty/pcre/LICENCE"),
                     "ENV_FLAGS": ("CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS")}
        source.constant.side_effect = lambda path, key: constants[key]
        source.dependency.return_value = {"wxwidgets": {key.lower(): constants[key] for key in ("VERSION", "URL", "SHA256")}}
        notices = ["licenses/wxwidgets/" + name for name in constants["LICENSES"]]
        for name in notices:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
        receipt = {"schema": 1, "inputs": {"version": constants["VERSION"], "url": constants["URL"],
                    "archive_sha256": constants["SHA256"], "flags": ["--prefix=/private/build", *constants["FLAGS"]],
                    "source_tree_sha256": "b" * 64, "source_dir": "/private/source", "environment": {key: "" for key in constants["ENV_FLAGS"]},
                    "compilers": {key: {"path": "/usr/bin/compiler", "version": "native compiler", "sha256": "c" * 64} for key in ("CC", "CXX")}},
                   "static_libraries": {name: "d" * 64 for name in ("lib/libwx_baseu-3.2.a", "lib/libwxregexu-3.2.a")}, "license_files": notices}
        path = "licenses/wxwidgets/provenance.json"
        manifest = {"static_libraries": [{"name": "wxWidgets", "provenance": path, "license_files": notices}],
                    "files": {name: {"sha256": stager.digest(self.root / name)} for name in notices}}
        self._save_wx(receipt, manifest)
        return source, receipt, manifest

    def _save_wx(self, receipt, manifest):
        path = self.root / "licenses/wxwidgets/provenance.json"
        path.write_text(json.dumps(receipt))
        manifest["files"][str(path.relative_to(self.root))] = {"sha256": stager.digest(path)}

    def test_static_wx_is_bound_to_source_configuration_and_notices(self):
        source, receipt, manifest = self._static_wx()
        stager.verify_linux_static_wx(self.root, manifest, source)
        path = self.root / "licenses/wxwidgets/provenance.json"
        original = path.read_text()
        path.write_text(original + " ")
        with self.assertRaisesRegex(ValueError, "checksum"):
            stager.verify_linux_static_wx(self.root, manifest, source)
        path.write_text(original)
        for key, value, message in (("version", "stale", "source pin"), ("archive_sha256", "stale", "source pin"),
                                     ("flags", ["--prefix=/private", "--enable-secretstore"], "configuration"),
                                     ("source_tree_sha256", "", "source-tree"), ("compilers", {}, "compiler identity"),
                                     ("environment", {}, "compiler flag")):
            with self.subTest(key=key):
                before = receipt["inputs"][key]
                receipt["inputs"][key] = value
                self._save_wx(receipt, manifest)
                with self.assertRaisesRegex(ValueError, message):
                    stager.verify_linux_static_wx(self.root, manifest, source)
                receipt["inputs"][key] = before
        self._save_wx(receipt, manifest)
        receipt["license_files"] = receipt["license_files"][:1]
        self._save_wx(receipt, manifest)
        with self.assertRaisesRegex(ValueError, "license list"):
            stager.verify_linux_static_wx(self.root, manifest, source)

    def test_missing_wx_archives_or_dynamic_substitution_are_refused(self):
        source, receipt, manifest = self._static_wx()
        receipt["static_libraries"].pop("lib/libwxregexu-3.2.a")
        self._save_wx(receipt, manifest)
        with self.assertRaisesRegex(ValueError, "archive identities"):
            stager.verify_linux_static_wx(self.root, manifest, source)
        manifest["libraries"] = [{"soname": "libwx_baseu-3.2.so.0"}]
        with self.assertRaisesRegex(ValueError, "linked statically"):
            stager.verify_linux_static_wx(self.root, manifest, source)
        manifest["static_libraries"] = []
        with self.assertRaisesRegex(ValueError, "pinned private static"):
            stager.verify_linux_static_wx(self.root, manifest, source)

    def _linux_closure(self):
        (self.root / "lib").mkdir()
        (self.root / "licenses").mkdir()
        (self.root / "lib/libexample.so.1").write_bytes(b"private library")
        (self.root / "licenses/example.txt").write_text("upstream license")
        (self.root / "lurker-veracrypt-create").write_bytes(b"creator")
        manifest = {"schema": 1, "libraries": [{"name": "libexample.so.1", "soname": "libexample.so.1",
                    "sha256": stager.digest(self.root / "lib/libexample.so.1"), "source_path": "/usr/lib/libexample.so.1",
                    "license_files": ["licenses/example.txt"]}], "files": {
                    name: {"sha256": stager.digest(self.root / name)} for name in ("lib/libexample.so.1", "licenses/example.txt")}}
        self._save_closure(manifest)
        def elf(path, _):
            return {"needed": ["libc.so.6"] if path.parent.name == "lib" else ["libexample.so.1"],
                    "search": ["$ORIGIN"] if path.parent.name == "lib" else ["$ORIGIN/lib"],
                    "soname": [path.name] if path.parent.name == "lib" else [], "interpreters": []}
        return manifest, elf

    def _save_closure(self, manifest):
        (self.root / "private-libraries.json").write_text(json.dumps(manifest))

    def test_linux_private_closure_binds_bytes_sonames_notices_and_origin(self):
        manifest, elf = self._linux_closure()
        with mock.patch.object(stager, "elf_info", side_effect=elf):
            self.assertEqual(manifest, stager.verify_linux_private_libraries(self.root, "veracrypt-create"))
            for field, value, message in (("license_files", [], "license"), ("source_path", "", "provenance"),
                                           ("soname", "libdifferent.so.1", "SONAME"), ("sha256", "stale", "checksum")):
                original = manifest["libraries"][0][field]
                manifest["libraries"][0][field] = value
                self._save_closure(manifest)
                with self.assertRaisesRegex(ValueError, message):
                    stager.verify_linux_private_libraries(self.root, "veracrypt-create")
                manifest["libraries"][0][field] = original
            self._save_closure(manifest)
            (self.root / "lib/libunrecorded.so").write_bytes(b"unrecorded")
            with self.assertRaisesRegex(ValueError, "unmanifested"):
                stager.verify_linux_private_libraries(self.root, "veracrypt-create")

    def test_linux_private_closure_refuses_host_runtime_and_ambient_fallback(self):
        manifest, elf = self._linux_closure()
        for name in ("libc.so.6", "ld-linux-x86-64.so.2", "libpthread.so.0", "libresolv.so.2"):
            with self.subTest(name=name):
                manifest["libraries"][0]["name"] = name
                self._save_closure(manifest)
                with self.assertRaisesRegex(ValueError, "forbidden"):
                    stager.verify_linux_private_libraries(self.root, "veracrypt-create")
        manifest["libraries"][0]["name"] = "libexample.so.1"
        self._save_closure(manifest)
        def host_glibc(path, tool):
            info = elf(path, tool)
            info["needed"].extend(["libresolv.so.2", "libutil.so.1", "libanl.so.1"])
            return info
        with mock.patch.object(stager, "elf_info", side_effect=host_glibc):
            stager.verify_linux_private_libraries(self.root, "veracrypt-create")
        def missing(path, tool):
            info = elf(path, tool)
            if path.name == "lurker-veracrypt-create":
                info["needed"].append("libfuse3.so.4")
            return info
        with mock.patch.object(stager, "elf_info", side_effect=missing):
            with self.assertRaisesRegex(ValueError, "missing dependency libfuse3.so.4"):
                stager.verify_linux_private_libraries(self.root, "veracrypt-create")
        def wrong_origin(path, tool):
            info = elf(path, tool)
            info["search"] = ["/usr/lib"]
            return info
        with mock.patch.object(stager, "elf_info", side_effect=wrong_origin):
            with self.assertRaisesRegex(ValueError, r"exact \$ORIGIN"):
                stager.verify_linux_private_libraries(self.root, "veracrypt-create")

    def test_linux_host_fuse_is_external_abi_bound_and_accepts_admin_updates(self):
        manifest, private_elf = self._linux_closure()
        name = "libfuse3.so.4"
        provider = Path("/usr/lib/x86_64-linux-gnu/libfuse3.so.4.0.1")
        host = {"name": name, "soname": name, "path": str(provider.parent / name),
                "machine": "Advanced Micro Devices X86-64", "build_sha256": "a" * 64,
                "build_resolved_path": str(provider), "required_by": ["lurker-veracrypt-create"],
                "producer_package": {"manager": "dpkg", "name": "libfuse3-4", "version": "fixture"}}
        manifest["host_libraries"] = [host]
        self._save_closure(manifest)
        original_digest = stager.digest
        def elf(path, tool):
            if path == provider:return {"soname": [name], "needed": ["libc.so.6"], "search": [], "interpreters": []}
            info = private_elf(path, tool)
            if path.name == "lurker-veracrypt-create":info["needed"].append(name)
            return info
        with mock.patch.object(stager.platform, "machine", return_value="x86_64"), mock.patch.object(stager, "elf_info", side_effect=elf), mock.patch.object(stager, "administrator_file", return_value=provider), mock.patch.object(stager, "linux_host_library", return_value=provider), mock.patch.object(stager, "digest", side_effect=lambda path: "b" * 64 if path == provider else original_digest(path)):
            stager.verify_linux_private_libraries(self.root, "veracrypt-create")
            observed = stager.verify_linux_host_libraries(self.root, "veracrypt-create", manifest, "/trusted/readelf")
            self.assertEqual("b" * 64, observed[0]["sha256"])
            self.assertEqual("a" * 64, observed[0]["build_sha256"])
            for field, value in (("path", "/tmp/libfuse3.so.4"), ("soname", "libfuse3.so.3"), ("required_by", ["unrelated"]), ("machine", "AArch64")):
                original = host[field]
                host[field] = value
                self._save_closure(manifest)
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "ABI/provenance"):
                    stager.verify_linux_private_libraries(self.root, "veracrypt-create")
                host[field] = original
            self._save_closure(manifest)
            with mock.patch.object(stager, "linux_host_library", return_value=Path("/usr/lib/different-provider")):
                with self.assertRaisesRegex(ValueError, "different host FUSE"):
                    stager.verify_linux_private_libraries(self.root, "veracrypt-create")

    def test_linux_private_closure_refuses_bundled_fuse_even_with_a_manifest(self):
        manifest, elf = self._linux_closure()
        manifest["libraries"][0]["name"] = "libfuse3.so.4"
        self._save_closure(manifest)
        with mock.patch.object(stager, "elf_info", side_effect=elf):
            with self.assertRaisesRegex(ValueError, "forbidden"):
                stager.verify_linux_private_libraries(self.root, "veracrypt-create")

    @mock.patch.object(stager.platform, "machine", return_value="x86_64")
    def test_multilib_search_skips_incompatible_host_files_only(self, machine):
        def provider(name, bits, cpu, abi=0):
            header = bytearray(20)
            header[:6] = b"\x7fELF" + bytes([bits, 1])
            header[7] = abi
            header[18:20] = cpu.to_bytes(2, "little")
            path = self.root / name / "libc.so.6"
            path.parent.mkdir()
            path.write_bytes(header)
            return path

        foreign = [provider("lib", 1, 3), provider("other", 2, 183), provider("bsd", 2, 62, 9)]
        native = provider("native", 2, 62, 3)
        self.assertEqual(stager.select_library([*foreign, native], linux=True), native)
        self.assertIsNone(stager.select_library(foreign, linux=True))
        # A bad private library must reach the strict audit, never fall back to the host.
        selected = stager.select_library([foreign[0], native], linux=True, prefix=foreign[0].parent)
        with self.assertRaisesRegex(ValueError, "unsupported ELF"):
            stager.elf_info(selected, "readelf")

    def test_linux_host_fuse_resolution_uses_native_loader_cache_before_defaults(self):
        name = "libfuse3.so.4"
        cache, default = self.root / "cache", self.root / "default"
        cache.mkdir();default.mkdir()
        header = bytearray(20);header[:6] = b"\x7fELF\x02\x01";header[18:20] = (62).to_bytes(2, "little")
        for path in (cache / name, default / name):path.write_bytes(header)
        result = mock.Mock(returncode=0, stdout=name + " (libc6,x86-64) => " + str(cache / name) + "\n")
        with mock.patch.object(stager.platform, "machine", return_value="x86_64"), mock.patch.object(stager.shutil, "which", return_value="/sbin/ldconfig"), mock.patch.object(stager.subprocess, "run", return_value=result), mock.patch.object(stager, "LINUX_HOST_LIBRARY_DIRS", (default,)), mock.patch.object(stager, "administrator_file", side_effect=lambda path: path.resolve()):
            self.assertEqual(cache / name, stager.linux_host_library(name))
            other_arch = bytearray(header);other_arch[18:20] = (183).to_bytes(2, "little");(cache / name).write_bytes(other_arch)
            self.assertEqual(default / name, stager.linux_host_library(name))

    def test_bsd_veracrypt_requires_complete_wxwidgets_notices(self):
        engine = self.root / "lurker-veracrypt-bsd"
        engine.write_bytes(b"\x7fELFfixture")
        engine.chmod(0o755)
        (self.root / "licenses").mkdir()
        exception = self.root / "licenses/wxWidgets.txt"
        exception.write_text("Exception notice")
        release = json.loads((stager.ROOT / stager.DIRECTORY / "veracrypt.json").read_bytes())
        pins = {name: data for name, data in stager.bsd_sources(release).items()
                if name != "libiconv" or stager.platform.system() == "FreeBSD"}
        notices = {"docs/licence.txt": "wxWidgets.txt", "docs/lgpl.txt": "wxWidgets-LGPL.txt"}
        source = mock.Mock()
        source.dependency.return_value = release
        source.constant.return_value = notices
        manifest = {"sources": pins, "binary": engine.name, "binary_sha256": stager.digest(engine),
                    "files": {engine.name: stager.digest(engine), "licenses/wxWidgets.txt": stager.digest(exception)}}
        receipt = self.root / "bsd-veracrypt-source.json"
        receipt.write_text(json.dumps(manifest))
        with mock.patch.object(stager, "verify_platform"), mock.patch.object(stager, "verify_bsd_patches"), mock.patch.object(stager, "verify_bsd_host_fuse"):
            with self.assertRaisesRegex(ValueError, "wxWidgets license texts are missing"):
                stager.validate_backend("veracrypt-bsd", self.root, source)
            library_license = "licenses/wxWidgets-LGPL.txt"
            (self.root / library_license).write_text("Library GPL")
            manifest["files"][library_license] = stager.digest(self.root / library_license)
            receipt.write_text(json.dumps(manifest))
            self.assertEqual(self.root, stager.validate_backend("veracrypt-bsd", self.root, source))

    def test_bsd_host_fuse_accepts_compatible_updates_and_records_current_provider(self):
        provider = self.root / "provider"
        provider.write_bytes(b"updated administrator-installed compatible library")
        host = {"api": "fuse2", "library": "libfuse.so.2", "path": "/usr/local/lib/libfuse.so.2", "sha256": "a" * 64}
        info = {"soname": [host["library"]]}
        engine = {"needed": [host["library"], "libc.so.7"]}
        with mock.patch.object(stager.platform, "system", return_value="FreeBSD"), \
                mock.patch.object(stager, "administrator_file", return_value=Path("/usr/local/lib/libfuse.so.2.9")), \
                mock.patch.object(stager.shutil, "which", return_value="/usr/bin/readelf"), \
                mock.patch.object(stager, "elf_info", side_effect=[info, engine]), \
                mock.patch.object(stager, "digest", return_value=stager.digest(provider)):
            observed = stager.verify_bsd_host_fuse(self.root, {"host_fuse": host})
        self.assertEqual(observed["sha256"], stager.digest(provider))
        self.assertEqual(observed["build_sha256"], "a" * 64)
        self.assertNotEqual(observed["sha256"], observed["build_sha256"])
        for field, invalid in (("api", "fuse3"), ("path", "/tmp/libfuse.so.2"), ("library", "libfuse.so.3"), ("sha256", "bad")):
            with mock.patch.object(stager.platform, "system", return_value="FreeBSD"):
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "ABI provenance"):
                    stager.verify_bsd_host_fuse(self.root, {"host_fuse": {**host, field: invalid}})
        with mock.patch.object(stager.platform, "system", return_value="FreeBSD"), \
                mock.patch.object(stager, "administrator_file", return_value=Path("/usr/local/lib/libfuse.so.2")), \
                mock.patch.object(stager.shutil, "which", return_value="/usr/bin/readelf"), \
                mock.patch.object(stager, "elf_info", side_effect=[{"soname": ["libfuse.so.3"]}, engine]):
            with self.assertRaisesRegex(ValueError, "SONAME/engine ABI"):
                stager.verify_bsd_host_fuse(self.root, {"host_fuse": host})

    def test_host_prerequisite_checks_symlink_target_and_all_ancestors(self):
        provider = self.root / "libfuse.so.2.9"
        provider.write_bytes(b"host fixture")
        alias = self.root / "libfuse.so.2"
        alias.symlink_to(provider.name)
        real_lstat = Path.lstat
        def administrator_stat(path):
            original = real_lstat(path)
            values = list(original)
            values[4] = 0
            values[0] &= ~0o022
            return os.stat_result(values)
        with mock.patch.object(Path, "lstat", administrator_stat):
            self.assertEqual(stager.administrator_file(alias), provider)
        def writable_target(path):
            info = administrator_stat(path)
            values = list(info)
            if path == provider:
                values[0] |= 0o020
            return os.stat_result(values)
        with mock.patch.object(Path, "lstat", writable_target):
            with self.assertRaisesRegex(ValueError, "administrator-controlled"):
                stager.administrator_file(alias)
        def unowned_ancestor(path):
            info = administrator_stat(path)
            values = list(info)
            if path == self.root:
                values[4] = 1234
            return os.stat_result(values)
        with mock.patch.object(Path, "lstat", unowned_ancestor):
            with self.assertRaisesRegex(ValueError, "administrator-controlled"):
                stager.administrator_file(alias)

    def test_openbsd_cryfs_staging_requires_root_contract_and_host_provider(self):
        manifest = {"native_build": {"fuse_provider": "OpenBSD base FUSE", "privilege": "root"},
                    "runtime": {"privilege": "root", "source_kind": "directory", "native_unveil_protocol": 1}}
        with mock.patch.object(stager, "verify_bsd_host_fuse") as verify:
            stager.verify_openbsd_cryfs(self.root, manifest)
            verify.assert_called_once_with(self.root, manifest, "cryfs")
        with self.assertRaisesRegex(ValueError, "administrator/base-FUSE"):
            stager.verify_openbsd_cryfs(self.root, {"native_build": {"fuse_provider": "OpenBSD base FUSE", "privilege": "user"}})

    def test_openbsd_cryfs_only_desktop_requires_native_authorization(self):
        with mock.patch.object(stager.platform, "system", return_value="OpenBSD"), mock.patch.object(stager.shutil, "which", return_value=None):
            with self.assertRaisesRegex(ValueError, "administrator policy"):
                stager.desktop_authorization({"cryfs"}, True)
        with mock.patch.object(stager.platform, "system", return_value="OpenBSD"), mock.patch.object(stager.shutil, "which", side_effect=lambda name, **kw: "/usr/local/bin/sudo" if name == "sudo" else None):
            self.assertEqual(["cryfs"], stager.desktop_authorization({"cryfs"}, True)["required_for"])
        with mock.patch.object(stager.platform, "system", return_value="NetBSD"):
            self.assertIsNone(stager.desktop_authorization({"cryfs"}, True))

    def test_openbsd_fuse_audit_inspects_the_selected_cryfs_executable(self):
        manifest = {"host_fuse": {"api": "fuse2", "library": "libfuse.so.4.0", "path": "/usr/lib/libfuse.so.4.0", "sha256": "a" * 64}}
        with mock.patch.object(stager.platform, "system", return_value="OpenBSD"), mock.patch.object(stager, "administrator_file", return_value=Path("/usr/lib/libfuse.so.4.0")), mock.patch.object(stager.shutil, "which", return_value="/usr/bin/readelf"), mock.patch.object(stager, "elf_info", side_effect=[{"soname": ["libfuse.so.4.0"]}, {"needed": ["libfuse.so.4.0"]}]) as inspect, mock.patch.object(stager, "digest", return_value="b" * 64):
            result = stager.verify_bsd_host_fuse(self.root, manifest, "cryfs")
            self.assertEqual(self.root / "cryfs", inspect.call_args.args[0])
            self.assertEqual("b" * 64, result["sha256"])
            self.assertEqual("a" * 64, result["build_sha256"])

    def test_rust_notices_follow_the_build_receipt_and_verify_registry_bytes(self):
        source = mock.Mock(root=self.root / "project", commit="a" * 40)
        source.root.mkdir()
        product_manifest = source.root / "lurker/Cargo.toml"
        product_manifest.parent.mkdir()
        product_manifest.touch()
        binary = self.root / "lurker"
        binary.touch()
        registry = self.root / "cargo/registry"
        crate = "example-crate-1.0.0"
        directory = registry / "src/mirror" / crate
        directory.mkdir(parents=True)
        (directory / "Cargo.toml").write_text('[package]\nname="example-crate"\nversion="1.0.0"\nlicense-file="terms.txt"\n')
        (directory / "terms.txt").write_text("Declared license")
        (directory / "NOTICE").write_text("Exact upstream notice")
        archive = registry / "cache/mirror" / (crate + ".crate")
        archive.parent.mkdir(parents=True)
        with tarfile.open(archive, "w:gz") as stream:
            stream.add(directory, arcname=crate)
        registry_source = "registry+https://github.com/rust-lang/crates.io-index"
        source.read.return_value = (f'[[package]]\nname="example-crate"\nversion="1.0.0"\n'
                                    f'source="{registry_source}"\nchecksum="{stager.digest(archive)}"\n').encode()
        log = self.root / "rust-build.log"
        events = [{"reason": "compiler-artifact", "package_id": registry_source + "#example-crate@1.0.0",
                   "manifest_path": str(directory / "Cargo.toml")},
                  {"reason": "compiler-artifact", "package_id": "path+file:///project#0.1.0",
                   "manifest_path": str(product_manifest), "executable": str(binary)},
                  {"reason": "build-finished", "success": True}]
        log.write_text("\n".join(map(json.dumps, events)))
        destination = self.root / "notices"
        receipt = stager.record_rust_notices(log, source, binary.parent, [binary.name], destination)
        source.read.assert_called_once_with("lurker/Cargo.lock")
        catalog = json.loads((destination / "packages.json").read_text())
        self.assertEqual(catalog["packages"][0]["notices"], ["NOTICE", "terms.txt"])
        self.assertEqual(receipt["files"][crate + "/NOTICE"]["sha256"], stager.digest(directory / "NOTICE"))
        archive.write_bytes(b"different archive")
        with self.assertRaisesRegex(ValueError, "differs from Cargo.lock"):
            stager.record_rust_notices(log, source, binary.parent, [binary.name], self.root / "new-notices")

    def test_stager_copies_and_attests_rust_notices(self):
        args, source = self._stage_fixture()
        notices = args.binary_manifest.parent / "rust-notices"
        notices.mkdir()
        (notices / "packages.json").write_text("[]")
        provenance = json.loads(args.binary_manifest.read_text())
        provenance["rust_notices"] = {"files": stager.file_manifest(notices)}
        args.binary_manifest.write_text(json.dumps(provenance))
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", return_value="/trusted/tool"), mock.patch.object(stager, "audit_dependencies", return_value=[]):
            self.assertEqual(0, stager.stage(args))
            installed = args.output / "share/lurker/licenses/rust/packages.json"
            self.assertEqual(installed.read_text(), "[]")
            self.assertFalse((args.output / "share/lurker/licenses/fonts").exists())
            args.output = self.root / "invalid-package"
            (notices / "packages.json").write_text("modified")
            with self.assertRaisesRegex(ValueError, "notice inventory differs"):
                stager.stage(args)
            self.assertFalse(args.output.exists())

    def test_creator_only_staging_keeps_private_libraries_and_provenance(self):
        args, source = self._stage_fixture()
        directory = self.root / "creator"
        (directory / "lib").mkdir(parents=True)
        (directory / "licenses").mkdir()
        for name in ("lurker-veracrypt-create", "creator-source.json", "private-libraries.json", "lib/libexample.so.1", "licenses/example.txt"):
            (directory / name).write_text(name)
        (directory / "private-libraries.json").write_text("{}")
        args.select = ["veracrypt"]
        args.backend = ["veracrypt-create=" + str(directory)]
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", return_value="/trusted/tool"), mock.patch.object(stager, "validate_backend", return_value=directory), mock.patch.object(stager, "audit_dependencies", return_value=[]), mock.patch.object(stager, "verify_linux_host_libraries", return_value=[]):
            self.assertEqual(0, stager.stage(args))
        self.assertEqual("lib/libexample.so.1", (args.output / "libexec/lurker/backends/lib/libexample.so.1").read_text())
        self.assertEqual("{}", (args.output / "libexec/lurker/backends/private-libraries.json").read_text())
        self.assertEqual("{}", (args.output / "share/lurker/provenance/veracrypt-create-libraries.json").read_text())

    def test_userspace_package_keeps_creator_loader_inventory_beside_executables(self):
        args, source = self._stage_fixture()
        args.filesystem_sources = self.root / "filesystem-sources"
        self.enterContext(mock.patch.object(stager.filesystem_delivery, "stage_linux"))
        directory = self.root / "userspace"
        (directory / "lib").mkdir(parents=True)
        (directory / "licenses").mkdir()
        for name in (*stager.ENTRY["veracrypt-userspace"], "userspace-crypto-source.json", "private-libraries.json", "lib/libexample.so.1", "licenses/example.txt"):
            (directory / name).write_text(name)
        (directory / "private-libraries.json").write_text("{}")
        args.select = ["veracrypt"]
        args.backend = ["veracrypt-userspace=" + str(directory)]
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", return_value="/trusted/tool"), mock.patch.object(stager, "validate_backend", return_value=directory), mock.patch.object(stager, "audit_dependencies", return_value=[]), mock.patch.object(stager, "verify_linux_host_libraries", return_value=[]):
            self.assertEqual(0, stager.stage(args))
        name = "libexec/lurker/backends/private-libraries.json"
        self.assertEqual("{}", (args.output / name).read_text())
        manifest = json.loads((args.output / "share/lurker/manifest.json").read_text())
        self.assertEqual(stager.digest(args.output / name), manifest["files"][name]["sha256"])
        self.assertEqual(manifest["userspace_filesystem"], {"bundled": True,
            "helper": "lurker-fs", "protocol": 5, "contract": "private-crypto-external-filesystem"})
        self.assertFalse((args.output / "libexec/lurker/backends/lurker-fs").exists())

    def test_crypto_contract_rejects_legacy_filesystem_sdk(self):
        root = self.root / "crypto-contract"; root.mkdir()
        (root / "lurker-veracrypt").write_bytes(b"crypto")
        (root / "private-libraries.json").write_text("{}")
        source = mock.Mock()
        source.read.return_value = b"patch"
        source.dependency.return_value = {
            "veracrypt": {"repository": "upstream", "revision": "revision", "sha256": "archive"},
            "patches": {"native/linux/userspace/patches/veracrypt.patch": hashlib.sha256(b"patch").hexdigest()}}
        manifest = {"schema": 1, "protocol": "lurker-userspace-4",
            "contract": "private-crypto-external-filesystem", "source": ["upstream", "revision"],
            "source_archive_sha256": "archive", "patch_sha256": hashlib.sha256(b"patch").hexdigest(),
            "binary_sha256": stager.digest(root / "lurker-veracrypt"),
            "private_libraries_sha256": stager.digest(root / "private-libraries.json")}
        path = root / "userspace-crypto-source.json"; path.write_text(json.dumps(manifest))
        stager.verify_linux_crypto_contract(root, source)
        driver = root / "lurker-fs"; driver.write_bytes(b"external only")
        with self.assertRaisesRegex(ValueError, "filesystem driver"):
            stager.verify_linux_crypto_contract(root, source)
        driver.unlink()
        manifest["contract"] = "legacy-bundled-filesystem"; path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "contract or provenance"):
            stager.verify_linux_crypto_contract(root, source)

    def test_dragonfly_binding_derivatives_cannot_change_crypto_or_add_modules(self):
        modules = self.root / "mods"
        modules.mkdir()
        originals = {"jfuse-api-0.7.3.jar": b"original API", "fuse-nio-adapter-5.1.0.jar": b"original NIO",
                     "cryptofs-2.8.0.jar": b"original CryptoFS", "cryptolib-2.2.0.jar": b"original cryptolib",
                     "siv-mode-1.5.2.jar": b"original SIV"}
        lock = {"sha256": {n: hashlib.sha256(b).hexdigest() for n, b in originals.items()}}
        for name, data in originals.items():
            (modules / name).write_bytes(data)
        (self.root / "source").mkdir(exist_ok=True)
        (self.root / "source/pom.xml").write_text("<project><version>9</version></project>")
        (modules / "lurker-cryptomator-9.jar").write_bytes(b"helper")
        derived = {}
        for name in ("jfuse-api-0.7.3.jar", "fuse-nio-adapter-5.1.0.jar", "jfuse-dragonfly-0.7.3.jar"):
            (modules / name).write_bytes(("native " + name).encode())
            derived[name] = stager.digest(modules / name)
        stager.verify_cryptomator_dependencies(self.root, lock, derived)
        for name in ("cryptofs-2.8.0.jar", "cryptolib-2.2.0.jar", "siv-mode-1.5.2.jar"):
            with self.subTest(name=name):
                (modules / name).write_bytes(b"changed crypto")
                forged = {**derived, name: stager.digest(modules / name)}
                with self.assertRaisesRegex(ValueError, "dependencies differ"):
                    stager.verify_cryptomator_dependencies(self.root, lock, forged)
                (modules / name).write_bytes(originals[name])
        (modules / "unexpected.jar").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "dependencies differ"):
            stager.verify_cryptomator_dependencies(self.root, lock, derived)

    def test_cryptomator_helper_runtime_sources_match_selected_commit(self):
        names = ("src/main/java/org/lurker/cryptomator/Main.java", "src/main/java/module-info.java",
                 "src/main/java/org/lurker/cryptomator/Storage.java", "src/main/resources/storage.properties", "pom.xml")
        for name in names:
            path = self.root / "source" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        source = mock.Mock()
        source.files.return_value = ["lurker/native/folder/cryptomator/" + name for name in names if name.startswith("src/main/")]
        source.read.side_effect = lambda name: name.removeprefix("lurker/native/folder/cryptomator/").encode()
        stager.verify_cryptomator_sources(self.root, source)
        for name in names:
            path = self.root / "source" / name
            original = path.read_bytes()
            path.write_bytes(b"older helper")
            with self.assertRaisesRegex(ValueError, "helper source differs"):
                stager.verify_cryptomator_sources(self.root, source)
            path.write_bytes(original)
        extra = self.root / "source/src/main/java/Untracked.java"
        extra.write_text("untracked helper")
        with self.assertRaisesRegex(ValueError, "source inventory differs"):
            stager.verify_cryptomator_sources(self.root, source)
        extra.unlink()
        (self.root / "source" / names[2]).unlink()
        with self.assertRaisesRegex(ValueError, "source inventory differs"):
            stager.verify_cryptomator_sources(self.root, source)

    def test_source_inventory_uses_selected_git_revision_or_export_manifest(self):
        source = object.__new__(stager.Source)
        source.root = self.root
        source.commit = "a" * 40
        source.manifest = None
        prefix = "lurker/native/folder/cryptomator/src/main/"
        names = [prefix + "java/Main.java", prefix + "resources/storage.properties"]
        with mock.patch.object(stager.subprocess, "check_output", return_value=("\0".join(names) + "\0").encode()) as command:
            self.assertEqual(names, source.files(prefix))
            self.assertEqual(source.commit, command.call_args.args[0][-3])
        source.manifest = {"files": {name: {} for name in [*names, "Cargo.toml"]}}
        self.assertEqual(names, source.files(prefix))
        with self.assertRaisesRegex(ValueError, "unsafe relative path"):
            source.files("../outside/")

    def test_cryptomator_requires_entry_sources_even_if_source_inventory_omits_them(self):
        (self.root / "source").mkdir()
        (self.root / "source/pom.xml").write_bytes(b"pom.xml")
        source = mock.Mock()
        source.files.return_value = []
        with self.assertRaisesRegex(ValueError, "source inventory differs"):
            stager.verify_cryptomator_sources(self.root, source)

    def test_cryptomator_patch_provenance_binds_source_archive_diff_and_outputs(self):
        module = "org.cryptomator.cryptofs"
        name = "org/example/Storage.java"
        old, new = "class Storage { int value = 1; }\n", "class Storage { int value = 2; }\n"
        for path in ("mods", "patches", "source/linux-patches", "source/upstream", "source/patched-modules/" + module + "/org/example"):
            (self.root / path).mkdir(parents=True, exist_ok=True)
        archive = self.root / "source/upstream/cryptofs-2.8.0-sources.jar"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr(name, old)
        patch = ("--- a/" + name + "\n+++ b/" + name + "\n@@ -1 +1 @@\n-" + old + "+" + new).encode()
        entry = {"module": module, "artifact": "org.cryptomator:cryptofs:2.8.0:jar:sources",
                 "base_jar": "cryptofs-2.8.0.jar", "patch": "crypto.patch", "jar": "crypto.jar",
                 "source_sha256": stager.digest(archive)}
        config = json.dumps({"schema": 1, "modules": [entry]}).encode()
        (self.root / "source/linux-patches/manifest.json").write_bytes(config)
        (self.root / "source/linux-patches/crypto.patch").write_bytes(patch)
        base = self.root / "mods/cryptofs-2.8.0.jar"
        base.write_bytes(b"upstream binary")
        binary = self.root / "patches/crypto.jar"
        binary.write_bytes(b"compiled patch")
        unit = self.root / "source/patched-modules" / module / name
        unit.write_text(new)
        record = {**entry, "base_sha256": stager.digest(base), "patch_sha256": stager.hashlib.sha256(patch).hexdigest(),
                  "jar_sha256": stager.digest(binary), "source_files": {name: stager.digest(unit)}}
        manifest = {"linux_patches": {"configuration_sha256": stager.hashlib.sha256(config).hexdigest(), "modules": [record], "runtime_verified": True}}
        lock = {"sha256": {base.name: stager.digest(base)}}
        prefix = "lurker/native/folder/cryptomator/linux-patches/"
        inputs = {prefix + "manifest.json": config, prefix + "crypto.patch": patch}
        source = mock.Mock()
        source.files.return_value = list(inputs)
        source.read.side_effect = inputs.__getitem__
        inputs["tools/lurker-build/src/backends/build-cryptomator.py"] = (SCRIPT.parents[1] / "backends/build-cryptomator.py").read_bytes()
        source.constant.side_effect = lambda path, key: stager.Source.constant(source, path, key)
        stager.verify_cryptomator_patches(self.root, manifest, source, lock)
        with self.assertRaisesRegex(ValueError, "module is unreviewed"):
            stager.verify_cryptomator_patches(self.root, manifest, source, {"sha256": {"cryptofs-999.jar": "other"}})
        for file, message in ((base, "base module differs"), (binary, "binary differs"), (archive, "upstream source differs")):
            original = file.read_bytes()
            file.write_bytes(b"changed")
            with self.subTest(file=file.name), self.assertRaisesRegex(ValueError, message):
                stager.verify_cryptomator_patches(self.root, manifest, source, lock)
            file.write_bytes(original)
        unit.write_text(new.replace("= 2", "= 3"))
        record["source_files"][name] = stager.digest(unit)
        with self.assertRaisesRegex(ValueError, "do not reproduce the reviewed patch"):
            stager.verify_cryptomator_patches(self.root, manifest, source, lock)

    def test_cryptomator_patch_artifact_cannot_add_patch_to_unpatched_source(self):
        source = mock.Mock()
        source.files.return_value = []
        stager.verify_cryptomator_patches(self.root, {}, source, {})
        with self.assertRaisesRegex(ValueError, "patches absent"):
            stager.verify_cryptomator_patches(self.root, {"linux_patches": {}}, source, {})

    def test_cryptomator_module_path_matches_the_actual_locked_dependency_bytes(self):
        modules = self.root / "mods"
        modules.mkdir()
        (self.root / "source").mkdir(exist_ok=True)
        (self.root / "source/pom.xml").write_text("<project><version>9</version></project>")
        (modules / "lurker-cryptomator-9.jar").write_bytes(b"helper")
        dependency = modules / "backend.jar"
        dependency.write_bytes(b"locked dependency")
        lock = {"sha256": {dependency.name: stager.digest(dependency)}}
        stager.verify_cryptomator_dependencies(self.root, lock)
        dependency.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "runtime dependencies differ"):
            stager.verify_cryptomator_dependencies(self.root, lock)
        dependency.write_bytes(b"locked dependency")
        (modules / "unreviewed.module").mkdir()
        with self.assertRaisesRegex(ValueError, "unreviewed entries"):
            stager.verify_cryptomator_dependencies(self.root, lock)

    def test_freebsd_cryptomator_binds_native_sources_and_only_reviewed_module_derivations(self):
        prefix = "lurker/native/folder/cryptomator/"
        source_bytes = {prefix + "freebsd/sources.json": json.dumps({"archives": {}}).encode(),
                        prefix + "src/main/java/Main.java": b"native helper",
                        "tools/lurker-build/src/backends/build-freebsd-cryptomator.py": b"native builder",
                        "tools/lurker-build/src/backends/build-cryptomator.py": b"shared builder",
                        "tools/lurker-build/src/lurker_build/common/recipes/cryptomator.py": b"jar names"}
        source = mock.Mock()
        source.files.return_value = [name for name in source_bytes if name.startswith(prefix)]
        source.read.side_effect = source_bytes.__getitem__
        originals = {name: name.encode() for name in
                     ["jfuse-api-0.7.3.jar", "fuse-nio-adapter-5.1.0.jar", "cryptofs.jar"]}
        lock = {"sha256": {name: hashlib.sha256(data).hexdigest() for name, data in originals.items()}}
        inputs = {name: hashlib.sha256(data).hexdigest() for name, data in source_bytes.items()}
        for name, data in source_bytes.items():
            path = self.root / "source/build-inputs" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        modules = self.root / "mods"
        modules.mkdir()
        (self.root / "source").mkdir(exist_ok=True)
        (self.root / "source/pom.xml").write_text("<project><version>9</version></project>")
        (modules / "lurker-cryptomator-9.jar").write_bytes(b"helper")
        derivations = {}
        for name, data in originals.items():
            changed = name != "cryptofs.jar"
            (modules / name).write_bytes(b"native " + data if changed else data)
            if changed:
                base = self.root / "source/base-jars" / name
                base.parent.mkdir(parents=True, exist_ok=True)
                base.write_bytes(data)
                derivations[name] = {"original_sha256": lock["sha256"][name],
                                     "derived_sha256": stager.digest(modules / name)}
        native = modules / "jfuse-freebsd-amd64-0.7.3.jar"
        native.write_bytes(b"genuine native platform")
        manifest = {"backend": "cryptomator", "protocol": 1, "managed_close_protocol": 1,
                    "native_fs_fuse_bundled": False, "crypto_algorithms_changed": False,
                    "source_files": inputs, "complete_build_source_kit": inputs,
                    "port_inputs": {"archives": {}}, "original_runtime_dependencies": lock["sha256"],
                    "derivations": derivations, "freebsd_platform_sha256": stager.digest(native)}
        with mock.patch.object(stager, "verify_freebsd_cryptomator_host_fuse", return_value={}):
            stager.verify_freebsd_cryptomator(self.root, manifest, source, lock)
            for capability in [None, True, "1", 1.0, 2]:
                altered = dict(manifest, managed_close_protocol=capability)
                with self.assertRaisesRegex(ValueError, "managed-close"):
                    stager.verify_freebsd_cryptomator(self.root, altered, source, lock)
            for name in ["cryptofs.jar", "jfuse-api-0.7.3.jar", native.name]:
                path = modules / name
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "runtime dependencies differ"):
                    stager.verify_freebsd_cryptomator(self.root, manifest, source, lock)
                path.write_bytes(original)
            path = self.root / "source/build-inputs" / (prefix + "src/main/java/Main.java")
            path.write_bytes(b"different source")
            with self.assertRaisesRegex(ValueError, "checksum differs"):
                stager.verify_freebsd_cryptomator(self.root, manifest, source, lock)

    def test_package_records_native_or_rolling_release(self):
        for distro, version, release in (("debian", "stable", "stable"), ("arch", "", "rolling"),
                                         ("gentoo", "snapshot", "rolling")):
            with mock.patch.object(stager.platform, "freedesktop_os_release", return_value={"ID": distro, "VERSION_ID": version}):
                self.assertEqual(stager.release_target("Linux"),
                                 {"os": "Linux", "distribution": distro, "release": release})
        with mock.patch.object(stager.platform, "release", return_value="stable"):
            self.assertEqual(stager.release_target("FreeBSD"), {"os": "FreeBSD", "release": "stable"})

    def test_package_release_uses_the_staged_architecture(self):
        system, machine = stager.platform.system(), stager.platform.machine()
        manifest = {"os": system, "architecture": machine, "target": stager.release_target(system)}
        stager.verify_platform(manifest)
        with self.assertRaisesRegex(ValueError, "OS/architecture"):
            stager.verify_platform(manifest | {"architecture": "wrong"})
        with self.assertRaisesRegex(ValueError, "staged operating system"):
            stager.verify_platform(manifest | {"os": "other"})

    def _stage_fixture(self):
        binaries = self.root / "binaries"
        binaries.mkdir()
        for name in ("lurker", "lurker-helper"):
            (binaries / name).write_bytes(b"\x7fELFfixture-only-never-executed")
            (binaries / name).chmod(0o755)
        provenance = {"schema": 1, "backend": "binaries", "source_commit": "a" * 40, "os": "Linux",
                      "architecture": stager.platform.machine(), "files": {name: {"sha256": stager.digest(binaries / name)} for name in ("lurker", "lurker-helper")}}
        manifest = self.root / "binaries.json"
        manifest.write_text(json.dumps(provenance))
        source = mock.Mock()
        source.commit = provenance["source_commit"]
        source.read.return_value = b"package license"
        args = argparse.Namespace(source_root=self.root, source_commit=source.commit, source_manifest=None,
                                  select=["luks"], backend=[], binaries=binaries, binary_manifest=manifest,
                                  output=self.root / "package", desktop=False)
        return args, source

    def test_private_umask_keeps_work_private_and_installed_runtime_readable(self):
        args, source = self._stage_fixture()
        args.select = ["cryptomator"]
        directory = self.root / "cryptomator-input"
        previous = os.umask(0o077)
        try:
            (directory / "runtime/bin").mkdir(parents=True)
            (directory / "runtime/lib/server").mkdir(parents=True)
            (directory / "licenses").mkdir()
            for name in ("lurker-cryptomator", "runtime/bin/java", "runtime/lib/server/libjvm.so",
                         "manifest.json", "licenses/notice.txt"):
                (directory / name).write_bytes(name.encode())
            for name in stager.ENTRY["cryptomator"]:
                (directory / name).chmod(0o700)
            (directory / "runtime/lib/libjvm.so").symlink_to("server/libjvm.so")
            args.backend = ["cryptomator=" + str(directory)]
            with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", return_value="/trusted/tool"), mock.patch.object(stager, "validate_backend", return_value=directory), mock.patch.object(stager, "audit_dependencies", return_value=[]):
                self.assertEqual(0, stager.stage(args))
        finally:
            os.umask(previous)
        prefix = args.output.resolve()
        self.assertEqual(0o700, stat.S_IMODE(prefix.parent.stat().st_mode))
        self.assertEqual(0o755, stat.S_IMODE(prefix.stat().st_mode))
        for path in prefix.rglob("*"):
            if path.is_symlink():
                self.assertEqual("server/libjvm.so", os.readlink(path))
            elif path.is_dir():
                self.assertEqual(0o755, stat.S_IMODE(path.stat().st_mode), str(path))
            else:
                executable = path.name in ("lurker", "lurker-helper", "lurker-cryptomator", "java")
                self.assertEqual(0o755 if executable else 0o644, stat.S_IMODE(path.stat().st_mode), str(path))
        with tarfile.open(prefix / "package.tar.gz") as archive:
            for member in archive:
                if member.isdir():
                    self.assertEqual(0o755, member.mode)
                elif member.isfile():
                    executable = Path(member.name).name in ("lurker", "lurker-helper", "lurker-cryptomator", "java")
                    self.assertEqual(0o755 if executable else 0o644, member.mode, member.name)

    def _softraid_stage_fixture(self):
        args, source = self._stage_fixture()
        args.select = ["softraid"]
        provenance = json.loads(args.binary_manifest.read_text())
        provenance["os"] = "OpenBSD"
        args.binary_manifest.write_text(json.dumps(provenance))
        return args, source

    def test_desktop_native_package_requires_external_authorization_executable(self):
        args, source = self._stage_fixture()
        font_notices = {name: ("upstream font notice " + name).encode()
                        for name in ("InterTight-OFL.txt", "JetBrainsMono-OFL.txt", "README.md")}
        source.read.side_effect = lambda name: (font_notices[Path(name).name]
            if name.startswith("lurker/crates/lurker-desktop/ui/fonts/") else b"package license")
        args.desktop = True
        binary = args.binaries / "lurker-desktop"
        binary.write_bytes(b"\x7fELFfixture-never-executed")
        binary.chmod(0o755)
        provenance = json.loads(args.binary_manifest.read_text())
        provenance["files"][binary.name] = {"sha256": stager.digest(binary)}
        args.binary_manifest.write_text(json.dumps(provenance))
        def without_authorization(name, **kwargs):
            return None if name in {"sudo", "pkexec"} else "/trusted/" + name
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", side_effect=without_authorization):
            with self.assertRaisesRegex(ValueError, "pkexec or sudo plus an administrator policy"):
                stager.stage(args)
        self.assertFalse(args.output.exists())
        def sudo_present(name, **kwargs):
            return None if name == "pkexec" else "/trusted/" + name
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", side_effect=sudo_present), mock.patch.object(stager, "audit_dependencies", return_value=[]):
            self.assertEqual(0, stager.stage(args))
        manifest = json.loads((args.output / "share/lurker/manifest.json").read_text())
        for name, data in font_notices.items():
            relative = "share/lurker/licenses/fonts/" + name
            self.assertEqual(data, (args.output / relative).read_bytes())
            self.assertEqual(hashlib.sha256(data).hexdigest(), manifest["files"][relative]["sha256"])
        authorization = manifest["desktop_authorization"]
        self.assertEqual(["luks"], authorization["required_for"])
        self.assertEqual({"sudo": "/trusted/sudo"}, authorization["available"])
        self.assertIn("presence checked only", authorization["qualification"])
        self.assertIn("working administrator authorization", authorization["policy_requirement"])
        display = manifest["desktop_runtime"]
        self.assertIn("libxkbcommon-x11", display["display_sessions"]["X11"]["libraries"])
        self.assertIn("Wayland", display["display_sessions"])
        self.assertEqual("at least one readable system font indexed by Fontconfig", display["system_fonts"])
        self.assertIn("not performed by staging", display["qualification"])
        self.assertIn("dlopen", display["library_audit_scope"])
        self.assertEqual(["Xvfb", "xauth"], display["test_only_tools"])

    def test_bsd_desktop_declares_x11_runtime_without_claiming_display_execution(self):
        for system in ("FreeBSD", "DragonFly", "NetBSD", "OpenBSD"):
            with self.subTest(system=system):
                display = stager.desktop_display_requirements(system, True)
                self.assertEqual({"X11"}, set(display["display_sessions"]))
                self.assertIn("libxkbcommon-x11", display["display_sessions"]["X11"]["libraries"])
                self.assertIn("actual native winit window", display["qualification"])
                self.assertIsNone(stager.desktop_display_requirements(system, False))

    def test_login_user_folder_or_cli_only_does_not_require_desktop_elevation(self):
        with mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which") as lookup:
            self.assertIsNone(stager.desktop_authorization({"gocryptfs", "cryfs", "cryptomator"}, True))
            self.assertIsNone(stager.desktop_authorization({"luks", "geli", "cgd", "softraid"}, False))
        lookup.assert_not_called()
        for backend in ("luks1", "geli", "cgd", "softraid", "pefs", "veracrypt"):
            with self.subTest(backend=backend), mock.patch.object(stager.shutil, "which", return_value=None):
                with self.assertRaisesRegex(ValueError, "desktop native operations require"):
                    stager.desktop_authorization({backend}, True)

    def test_softraid_stages_host_tools_without_private_runtime_or_qualification_claim(self):
        args, source = self._softraid_stage_fixture()
        base = ["bioctl", "vnconfig", "disklabel", "newfs", "mount", "umount"]
        drivers = ["/usr/local/sbin/mkntfs", "/usr/local/bin/ntfs-3g",
                   "/usr/local/sbin/mkexfatfs", "/usr/local/sbin/mount.exfat-fuse"]
        tools = base + drivers
        paths = {tool: "/sbin/" + tool for tool in base} | {tool: tool for tool in drivers}
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="OpenBSD"), mock.patch.object(stager.shutil, "which", side_effect=lambda name, **kwargs: paths[name]) as lookup, mock.patch.object(stager, "audit_dependencies", return_value=[]), mock.patch.object(stager, "validate_backend") as private_runtime:
            self.assertEqual(0, stager.stage(args))
        self.assertEqual(tools, [call.args[0] for call in lookup.call_args_list])
        private_runtime.assert_not_called()
        manifest = json.loads((args.output / "share/lurker/manifest.json").read_text())
        self.assertEqual(["softraid"], manifest["selected_backends"])
        self.assertEqual({"softraid": tools}, manifest["host_tool_requirements"])
        self.assertEqual({Path(tool).name: path for tool, path in paths.items()}, manifest["host_tools"])
        self.assertFalse((args.output / "share/lurker/lurker_runtime").exists())
        self.assertEqual([], manifest["bundled_artifacts"])
        self.assertFalse(manifest["self_contained"])
        self.assertEqual("not performed by staging", manifest["native_operation_qualification"])
        self.assertEqual([], list((args.output / "libexec/lurker/backends").iterdir()))

    def test_softraid_missing_native_tool_blocks_publication(self):
        args, source = self._softraid_stage_fixture()
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="OpenBSD"), mock.patch.object(stager.shutil, "which", side_effect=lambda name, **kwargs: None if name == "bioctl" else "/sbin/" + name):
            with self.assertRaisesRegex(ValueError, "host tool missing: bioctl"):
                stager.stage(args)
        self.assertFalse(args.output.exists())
        self.assertFalse(list(self.root.glob(".package-*")))

    def test_competing_output_creation_is_preserved(self):
        args, source = self._stage_fixture()
        original = Path.symlink_to
        def competing(path, target, target_is_directory=False):
            if path == args.output:
                path.mkdir()
                (path / "owned-by-other-writer").write_text("keep")
            return original(path, target, target_is_directory=target_is_directory)
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", return_value="/trusted/host-tool"), mock.patch.object(stager, "audit_dependencies", return_value=[]), mock.patch.object(Path, "symlink_to", competing):
            with self.assertRaises(FileExistsError):
                stager.stage(args)
        self.assertEqual("keep", (args.output / "owned-by-other-writer").read_text())
        self.assertFalse(list(self.root.glob(".package-*")))

    def test_completed_tree_is_published_atomically_and_tar_has_normal_dirs(self):
        args, source = self._stage_fixture()
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", return_value="/trusted/host-tool"), mock.patch.object(stager, "audit_dependencies", return_value=[]):
            self.assertEqual(0, stager.stage(args))
        self.assertTrue(args.output.is_symlink())
        manifest = json.loads((args.output / "share/lurker/manifest.json").read_text())
        self.assertEqual(["luks"], manifest["selected_backends"])
        self.assertFalse(manifest["self_contained"])
        with tarfile.open(args.output / "package.tar.gz") as archive:
            names = archive.getnames()
            self.assertIn("lurker/bin/lurker", names)
            self.assertNotIn("lurker/package.tar.gz", names)
            self.assertEqual(0, archive.getmember("lurker/bin/lurker").uid)
            self.assertTrue(archive.getmember("lurker/bin").isdir())
        # Existing empty directories must also survive a second publication.
        actual = args.output.resolve()
        args.output.unlink()
        args.output.mkdir()
        with mock.patch.object(stager, "Source", return_value=source), mock.patch.object(stager.platform, "system", return_value="Linux"), mock.patch.object(stager.shutil, "which", return_value="/trusted/host-tool"):
            with self.assertRaisesRegex(ValueError, "must not exist"):
                stager.stage(args)
        self.assertTrue(actual.is_dir())
        self.assertTrue(args.output.is_dir())


if __name__ == "__main__":
    unittest.main()
