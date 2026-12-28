import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("folder_build", Path(__file__).parents[2] / "src/backends/build-folder-backends.py")
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


class CompilerLogTests(unittest.TestCase):
    def test_managed_stage_log_must_already_be_standard_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "compiler.log"
            with BUILD.compiler_log(path, managed=False) as stream:
                stream.write(b"previous build")
            with (path.parent / "other.log").open("w") as other, patch.object(sys, "stderr", other):
                with self.assertRaisesRegex(RuntimeError, "standard error"):
                    BUILD.compiler_log(path, managed=True)
            self.assertEqual(path.read_bytes(), b"previous build")


class ConanTests(unittest.TestCase):
    def test_cryfs_uses_boost_headers_from_the_locked_host_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "host-package"
            header = package / "include/boost/version.hpp"
            header.parent.mkdir(parents=True)
            header.touch()
            options = ["--lockfile", "test.lock"]

            def write_graph(args, cwd, log, env):
                self.assertEqual(args[-2:], options)
                target = Path(args[args.index("--out-file") + 1])
                target.write_text(json.dumps({"graph": {"nodes": {
                    "1": {"context": "host", "ref": "boost/1.84.0#fixture",
                          "package_folder": str(package)},
                    "2": {"context": "build", "ref": "boost/1.84.0#fixture",
                          "package_folder": str(root / "build-package")},
                }}}))

            with patch.object(BUILD, "run", side_effect=write_graph):
                path, prefix = BUILD.conan_boost_include(["conan"], options, root, root, None, {})
            self.assertEqual(path, header.parent.parent.resolve())
            self.assertEqual(prefix, "/usr/src/boost-1.84.0/include")


class NoticeTests(unittest.TestCase):
    def test_mac_conan_notice_copy_uses_private_app_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "conan/p/range-package/p/licenses/nested/LICENSE"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"retained upstream notice\n")
            source.chmod(0o664)
            destination = root / "notices"
            copy = destination / "range-package/nested/LICENSE"

            BUILD.copy_conan_notices(root, destination, "Darwin")
            self.assertEqual(copy.read_bytes(), source.read_bytes())
            self.assertEqual(copy.stat().st_mode & 0o777, 0o644)
            self.assertEqual(source.stat().st_mode & 0o777, 0o664)

    def test_rebuild_replaces_readonly_module_cache_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, output = root / "source", root / "LICENSE"
            source.write_text("updated notice")
            source.chmod(0o444)
            output.write_text("old notice")
            output.chmod(0o444)
            BUILD.copy_notice(source, output)
            BUILD.copy_notice(source, output)
            self.assertEqual(output.read_text(), "updated notice")
            self.assertEqual(output.stat().st_mode & 0o777, 0o644)
            self.assertFalse(list(root.glob(".notice-*")))

    def test_runtime_inventory_retains_vendor_patents_without_build_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            goroot, output = root / "toolchain", root / "notices"
            vendor = goroot / "src/vendor/example.org/crypto"
            vendor.mkdir(parents=True)
            (goroot / "LICENSE").write_text("Go BSD notice")
            (vendor / "PATENTS").write_text("patent grant")
            (vendor / "LICENSE").write_text("dependency notice")
            with patch.object(BUILD, "capture", return_value=str(goroot)):
                inventory = BUILD.go_runtime_notices(root, output)
            self.assertIn("LICENSE", inventory)
            self.assertIn("src/vendor/example.org/crypto/PATENTS", inventory)
            self.assertTrue(all(not Path(path).is_absolute() for path in inventory))

    def test_debian_runtime_notices_follow_the_selected_go_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            goroot = root / "lib/go-1.27"
            goroot.mkdir(parents=True)
            notice = root / "share/doc/golang-go/copyright"
            notice.parent.mkdir(parents=True)
            notice.write_text("selected Debian Go copyright")
            with patch.object(BUILD, "capture", return_value=str(goroot)), patch.dict(BUILD.os.environ, {}, clear=True):
                inventory = BUILD.go_runtime_notices(root, root / "notices")
            self.assertEqual(inventory, {"LICENSE": BUILD.sha256(notice)})

    def test_fedora_runtime_notices_match_the_selected_compiler_rpm(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            goroot, notices = root / "lib/golang", root / "share/licenses/golang"
            compiler = goroot / "bin/go"
            compiler.parent.mkdir(parents=True)
            compiler.touch()
            notices.mkdir(parents=True)
            unrelated = root / "share/doc/golang-go/copyright"
            unrelated.parent.mkdir(parents=True)
            unrelated.write_text("unrelated Debian compiler")
            files = [notices / "LICENSE", notices / "PATENTS"]
            for file in files:
                file.write_text(file.name)
            listing = "\n".join(f"{file} 7 123 {BUILD.sha256(file)}" for file in files)
            source = "x86_64 golang-1.27.5-2.fc45.src.rpm"
            owners = f"golang-bin {source}\ngolang {source}"

            def capture(argv, cwd):
                if argv == ["go", "env", "GOROOT"]:
                    return str(goroot)
                if "--dump" in argv:
                    return listing
                self.assertEqual(argv[-2:], [str(compiler), str(files[0])])
                return owners

            with (patch.object(BUILD, "capture", side_effect=capture),
                  patch.dict(BUILD.os.environ, {}, clear=True),
                  patch.object(BUILD.platform, "machine", return_value="x86_64"),
                  patch.object(BUILD.shutil, "which", side_effect={"go": str(compiler), "rpm": "/bin/rpm"}.get)):
                inventory = BUILD.go_runtime_notices(root, root / "notices")
                self.assertEqual(inventory, {file.name: BUILD.sha256(file) for file in files})
                files[1].write_text("changed")
                with self.assertRaisesRegex(RuntimeError, "differs from the Fedora RPM"):
                    BUILD.go_runtime_notices(root, root / "changed")
                files[1].write_text(files[1].name)
                for mismatch in (source.replace("x86_64", "i686"), source.replace("1.27.5", "1.27.4")):
                    owners = f"golang-bin {source}\ngolang {mismatch}"
                    with self.assertRaisesRegex(RuntimeError, "does not match"):
                        BUILD.go_runtime_notices(root, root / "unrelated")

    def test_homebrew_runtime_license_lives_above_libexec(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            goroot = root / "go/libexec"
            (goroot / "src").mkdir(parents=True)
            (goroot.parent / "LICENSE").write_text("Go BSD license")
            with patch.object(BUILD, "capture", return_value=str(goroot)), patch.dict(BUILD.os.environ, {}, clear=True):
                inventory = BUILD.go_runtime_notices(root, root / "notices")
            self.assertIn("LICENSE", inventory)
            self.assertEqual((root / "notices/LICENSE").read_text(), "Go BSD license")


class PlatformPatchTests(unittest.TestCase):
    def test_source_manifest_covers_each_target_patch(self):
        patches = set(BUILD.GO_FUSE["patches"].values())
        control = BUILD.INPUTS["cryfs"]["rename_qualification"]
        patches.update((control["tests"], control["candidate"]))
        for backend in ("gocryptfs", "cryfs"):
            for series in BUILD.INPUTS[backend]["patches"].values():
                patches.update(series)
        self.assertEqual(patches, BUILD.INPUTS["patch_sha256"].keys())
        for path in patches:
            self.assertTrue(BUILD.patch_bytes(path))

    def test_cryfs_rename_backport_is_isolated_from_release_and_durability_patches(self):
        tests = "native/folder/cryfs/rename-open-file-tests.patch"
        candidate = "native/folder/cryfs/rename-open-file.patch"
        for system in ("FreeBSD", "NetBSD", "Linux", "Darwin", "OpenBSD", "DragonFly"):
            normal = BUILD.selected_patches("cryfs", system)
            self.assertFalse({tests, candidate}.intersection(normal))
            if system in ("FreeBSD", "NetBSD"):
                self.assertEqual(BUILD.selected_patches("cryfs", system, rename_variant="baseline"), normal + [tests])
                self.assertEqual(BUILD.selected_patches("cryfs", system, rename_variant="candidate"),
                                 normal + [tests, candidate])
            else:
                with self.assertRaises(ValueError):
                    BUILD.selected_patches("cryfs", system, rename_variant="candidate")
        with self.assertRaises(ValueError):
            BUILD.selected_patches("gocryptfs", "FreeBSD", rename_variant="candidate")
        with self.assertRaises(ValueError):
            BUILD.selected_patches("cryfs", "FreeBSD", rename_variant="typo")
        changed = [line[6:] for line in BUILD.patch_bytes(candidate).decode().splitlines() if line.startswith("+++ b/")]
        self.assertEqual(changed, ["src/cryfs/impl/filesystem/CryOpenFile.cpp", "src/cryfs/impl/filesystem/CryOpenFile.h"])

    def test_cryfs_qualification_build_records_test_binary_license_and_exact_patch_copies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src"
            output = root / "output"
            output.mkdir()
            test = source / "build/FreeBSD/test/cryfs/cryfs-test"
            test.parent.mkdir(parents=True)
            test.write_bytes(b"test fixture")
            engine = source / "cryfs"
            engine.write_bytes(b"engine fixture")
            license = source / "LICENSE.txt"
            license.write_bytes(b"engine notice")
            patches = {name: BUILD.sha256(BUILD.ROOT / name) for name in
                       BUILD.selected_patches("cryfs", "FreeBSD", rename_variant="candidate")}
            with (patch.object(BUILD.platform, "system", return_value="FreeBSD"),
                  patch.object(BUILD, "source", return_value=source),
                  patch.object(BUILD, "patched_source", return_value=(source, patches)) as prepare,
                  patch.object(BUILD, "build_freebsd_cryfs", return_value=(engine, {"native_build": {}})) as build,
                  patch.object(BUILD, "freebsd_runtime_packages", return_value=("", [])),
                  patch.object(BUILD, "run"), patch.object(BUILD, "capture", return_value="fixture")):
                manifest = BUILD.build("cryfs", root, output, 1, rename_variant="candidate")
            self.assertEqual(prepare.call_args.kwargs["rename_variant"], "candidate")
            self.assertTrue(build.call_args.kwargs["rename_tests"])
            self.assertEqual(manifest["qualification_only"], {
                "rename_variant": "candidate", "test_sha256": BUILD.sha256(test)})
            self.assertEqual(manifest["patches"], patches)
            self.assertEqual(manifest["license_files"], {"LICENSE.txt": BUILD.sha256(license),
                             **{"patches/" + name: digest for name, digest in patches.items()}})

    def test_only_qualification_compiles_the_cryfs_test_executable(self):
        for builder in (BUILD.build_freebsd_cryfs, BUILD.build_netbsd_cryfs):
            for enable in (False, True):
                with (self.subTest(builder=builder.__name__, enable=enable),
                      patch.object(BUILD.shutil, "which", return_value="/usr/bin/tool"),
                      patch.object(BUILD, "netbsd_refuse_environment", return_value=({"LDFLAGS": ""}, {})),
                      patch.object(BUILD, "capture", return_value=" U __fuse_main"),
                      patch.object(BUILD, "run") as run):
                    _, manifest = builder(Path("/source"), 1, None, {}, rename_tests=enable)
                    options = manifest["native_build"]["configure"]
                    self.assertIn("-DBUILD_TESTING=" + ("ON" if enable else "OFF"), options)
                    self.assertEqual("cryfs-test" in run.call_args.args[0], enable)

    def test_dragonfly_retains_only_platform_and_block_publication_fixes(self):
        self.assertEqual(BUILD.selected_patches("cryfs", "DragonFly"), [
            "native/folder/cryfs/fsyncdir.patch",
            "native/folder/cryfs/dragonfly-platform.patch",
            "native/folder/cryfs/dragonfly-exclusive-create.patch",
        ])

    def test_mac_fuse_t_patch_preserves_common_durability_and_compiler_fixes(self):
        common = ["native/folder/cryfs/fsyncdir.patch"]
        linux = BUILD.selected_patches("cryfs", "Linux")
        mac = BUILD.selected_patches("cryfs", "Darwin")
        self.assertEqual(linux, common + ["native/folder/cryfs/linux-localstate.patch",
                                         "native/folder/cryfs/linux-exclusive-publication.patch"])
        self.assertEqual(mac, common + ["native/macos/cryfs-fuse-t.patch",
                                       "native/folder/cryfs/macos-exclusive-publication.patch"])
        compiler = (BUILD.ROOT / "native/macos/cryfs-fuse-t.patch").read_text()
        self.assertIn("IdWrapper.h", compiler)
        self.assertIn("fuse-t", compiler)
        self.assertIn("src/fspp/fuse/CMakeLists.txt", compiler)
        self.assertEqual(BUILD.selected_patches("gocryptfs", "Darwin"), [])

    def test_freebsd_cryfs_uses_pristine_upstream_source(self):
        self.assertEqual(BUILD.selected_patches("cryfs", "FreeBSD"), [])
        with tempfile.TemporaryDirectory() as directory:
            pristine = Path(directory) / "verified-upstream"
            with patch.object(BUILD, "run") as run, patch.object(BUILD, "capture") as capture:
                source, patches = BUILD.patched_source(
                    "cryfs", pristine, Path(directory), None, system="FreeBSD")
            self.assertEqual(source, pristine)
            self.assertEqual(patches, {})
            run.assert_not_called()
            capture.assert_not_called()


class DragonFlyModuleTests(unittest.TestCase):
    def test_unpinned_module_checksum_is_rejected_before_copying(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.sum").write_text(
                f"github.com/hanwen/go-fuse/v2 {BUILD.DRAGONFLY_GO_FUSE_VERSION} h1:expected\n")
            info = {"Path": "github.com/hanwen/go-fuse/v2",
                    "Version": BUILD.DRAGONFLY_GO_FUSE_VERSION, "Sum": "h1:changed"}
            with patch.object(BUILD, "capture", return_value=json.dumps(info)), \
                    patch.object(BUILD, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "pinned engine checksum"):
                    BUILD.dragonfly_go_fuse(root, root, None, {})
                run.assert_not_called()
            self.assertFalse((root / "go-fuse").exists())

    def test_modified_module_cache_is_rejected_before_patch_or_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.sum").write_text(
                f"github.com/hanwen/go-fuse/v2 {BUILD.DRAGONFLY_GO_FUSE_VERSION} h1:expected\n")
            info = {"Path": "github.com/hanwen/go-fuse/v2",
                    "Version": BUILD.DRAGONFLY_GO_FUSE_VERSION, "Sum": "h1:expected"}
            with patch.object(BUILD, "capture", return_value=json.dumps(info)), \
                    patch.object(BUILD, "run", side_effect=subprocess.CalledProcessError(1, ["go", "mod", "verify"])):
                with self.assertRaises(subprocess.CalledProcessError):
                    BUILD.dragonfly_go_fuse(root, root, None, {})
            self.assertFalse((root / "go-fuse").exists())
            self.assertFalse((root / "dragonfly.mod").exists())


class FreeBSDRuntimeTests(unittest.TestCase):
    def test_freebsd_cryfs_detaches_threads_on_fuse_mount_child_exit(self):
        with (patch.object(BUILD.shutil, "which", return_value="/usr/bin/tool"),
              patch.object(BUILD, "run") as run,
              patch.object(BUILD, "capture", return_value="native")):
            _, manifest = BUILD.build_freebsd_cryfs(Path("/source"), 1, None, {})
        configure = manifest["native_build"]["configure"]
        flags, = (arg for arg in configure if arg.startswith("-DCMAKE_CXX_FLAGS="))
        self.assertIn(flags, run.call_args_list[1].args[0])
        self.assertIn("-DBOOST_THREAD_DONT_PROVIDE_THREAD_DESTRUCTOR_CALLS_TERMINATE_IF_JOINABLE",
                      flags.split("=", 1)[1].split())

    def test_dragonfly_patched_port_uses_only_its_registered_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = "fusefs-libs-2.9.9_3"
            old = root / "licenses/fusefs-libs-2.9.9_2"
            old.mkdir(parents=True)
            notice = old / "LICENSE"
            notice.write_text("notice")
            outputs = {("ldd", "cryfs"): "libfuse.so.2 => /usr/local/lib/libfuse.so.2",
                       ("pkg", "which", "-q", "/usr/local/lib/libfuse.so.2"): owner,
                       ("pkg", "query", "%n %v %o", owner): "fusefs-libs 2.9.9_3 filesystems/fusefs-libs",
                       ("pkg", "query", "%L", owner): "LGPL21", ("pkg", "query", "%Fp", owner): str(notice)}
            with (patch.object(BUILD, "capture", side_effect=lambda argv, _: outputs[tuple(argv)]),
                  patch.object(BUILD, "FREEBSD_LICENSE_ROOT", root / "licenses")):
                BUILD.freebsd_runtime_packages(Path("cryfs"), root, root / "out", "DragonFly")
                self.assertEqual((root / "out" / owner / "LICENSE").read_text(), "notice")
                (old / "unregistered").touch()
                with self.assertRaisesRegex(RuntimeError, "license missing"):
                    BUILD.freebsd_runtime_packages(Path("cryfs"), root, root / "bad", "DragonFly")

    def test_static_boost_notice_is_retained_without_a_dynamic_dependency(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = "/usr/local/lib/libboost_filesystem.a"
            owner = "boost-libs-1.92.0"
            outputs = {("ldd", str(root / "cryfs")): "libc.so.8 => /usr/lib/libc.so.8",
                       ("pkg", "which", "-q", archive): owner,
                       ("pkg", "query", "%n %v %o", owner): "boost-libs 1.92.0 devel/boost-libs",
                       ("pkg", "query", "%L", owner): "BSL"}
            with patch.object(BUILD, "capture", side_effect=lambda argv, _: outputs[tuple(argv)]), \
                    patch.object(BUILD, "FREEBSD_LICENSE_ROOT", root / "licenses"):
                with self.assertRaisesRegex(RuntimeError, "package license missing"):
                    BUILD.freebsd_runtime_packages(root / "cryfs", root, root / "notices", static_libraries=[archive])
                notice = root / "licenses" / owner / "LICENSE"
                notice.parent.mkdir(parents=True)
                notice.write_text("Boost Software License")
                _, packages = BUILD.freebsd_runtime_packages(root / "cryfs", root, root / "notices", static_libraries=[archive])
                self.assertEqual(packages[0]["libraries"], [archive])
                self.assertEqual((root / "notices" / owner / "LICENSE").read_text(), notice.read_text())

    def test_missing_native_library_or_package_notice_blocks_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "cryfs"
            linked = "libfuse.so.2 => /usr/local/lib/libfuse.so.2 (0x123)"
            outputs = {("ldd", str(binary)): linked,
                       ("pkg", "which", "-q", "/usr/local/lib/libfuse.so.2"): "fusefs-libs-2.9.9",
                       ("pkg", "query", "%n %v %o", "fusefs-libs-2.9.9"): "fusefs-libs 2.9.9 sysutils/fusefs-libs",
                       ("pkg", "query", "%L", "fusefs-libs-2.9.9"): "LGPL21"}
            with patch.object(BUILD, "capture", side_effect=lambda argv, _: outputs[tuple(argv)]), \
                    patch.object(BUILD, "FREEBSD_LICENSE_ROOT", root / "native-licenses"):
                with self.assertRaisesRegex(RuntimeError, "package license missing"):
                    BUILD.freebsd_runtime_packages(binary, root, root / "notices")
                license_file = root / "native-licenses/fusefs-libs-2.9.9/LICENSE"
                license_file.parent.mkdir(parents=True)
                license_file.write_text("native dependency notice")
                observed, packages = BUILD.freebsd_runtime_packages(binary, root, root / "notices")
                self.assertEqual(observed, linked)
                self.assertEqual(packages[0]["origin"], "sysutils/fusefs-libs")
                self.assertEqual((root / "notices/fusefs-libs-2.9.9/LICENSE").read_text(),
                                 "native dependency notice")
            with patch.object(BUILD, "capture", return_value="libfuse.so.2 => not found"):
                with self.assertRaisesRegex(RuntimeError, "unresolved native runtime"):
                    BUILD.freebsd_runtime_packages(binary, root, root / "notices")


class MacStagingTests(unittest.TestCase):
    def test_isolated_folder_worker_loads_adjacent_packaging_support(self):
        command = ("import runpy, sys; saved=sys.path[:]; "
                   "backend=runpy.run_path(sys.argv[1])['macos_support'](); "
                   "assert saved == sys.path; print(backend.__file__)")
        actual = subprocess.check_output([sys.executable, "-I", "-B", "-c", command, SPEC.origin], text=True)
        self.assertEqual(Path(actual.strip()), Path(SPEC.origin).resolve().parents[1] / "packaging/macos_backend.py")

    def test_private_openmp_license_is_required_and_copied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            library = root / "llvm/lib/libomp.dylib"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"OpenMP runtime")
            notice = library.parent.parent / "LICENSE.TXT"
            notice.write_text("LLVM license with exception")
            module = SimpleNamespace(dependencies=lambda _: [str(library)])
            with patch.dict("sys.modules", {"macos_backend": module}):
                BUILD.macos_private_notices(root / "cryfs", {"cryfs-libs/libomp.dylib": "digest"}, root / "licenses")
                self.assertEqual((root / "licenses/llvm-openmp/LICENSE.TXT").read_text(), notice.read_text())
                notice.unlink()
                with self.assertRaisesRegex(RuntimeError, "license missing"):
                    BUILD.macos_private_notices(root / "cryfs", {"cryfs-libs/libomp.dylib": "digest"}, root / "licenses")
                with self.assertRaisesRegex(RuntimeError, "No reviewed"):
                    BUILD.macos_private_notices(root / "cryfs", {"cryfs-libs/unknown.dylib": "digest"}, root / "licenses")

    def test_failed_signing_does_not_publish_private_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def stage(binary, destination, libraries, architecture, *, fuse_runtime):
                self.assertEqual(fuse_runtime, "fuse-t")
                libraries.mkdir()
                destination.write_bytes(b"executable")
                library = libraries / "libomp.dylib"
                library.write_bytes(b"library")
                return [destination, library], ["/usr/local/lib/libfuse-t.dylib"]
            module = SimpleNamespace(FOLDER_FUSE_MOUNT={}, stage_macho=stage, fuse_runtime_info=lambda _: {}, sha256=BUILD.sha256)
            with patch.dict("sys.modules", {"macos_backend": module}), patch.object(
                    BUILD.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "codesign")):
                with self.assertRaises(subprocess.CalledProcessError):
                    BUILD.stage_macos_cryfs(root / "input", root)
            self.assertFalse((root / "cryfs").exists())
            self.assertFalse((root / "cryfs-libs").exists())
            self.assertFalse(list(root.glob(".cryfs-stage-*")))

    def test_existing_macos_artifact_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "cryfs"
            binary.write_bytes(b"previous artifact")
            module = SimpleNamespace(FOLDER_FUSE_MOUNT={}, stage_macho=None, fuse_runtime_info=None, sha256=None)
            with patch.dict("sys.modules", {"macos_backend": module}):
                with self.assertRaisesRegex(RuntimeError, "already exists"):
                    BUILD.stage_macos_cryfs(root / "input", root)
            self.assertEqual(binary.read_bytes(), b"previous artifact")


class PatchedSourceTests(unittest.TestCase):
    def make_source(self, root):
        source = root / "source"
        source.mkdir()
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=source, text=True, stderr=subprocess.STDOUT)
        git("init", "-q")
        git("config", "user.name", "Fixture")
        git("config", "user.email", "fixture@example.invalid")
        (source / "unit.cc").write_text("original\n")
        git("add", "unit.cc")
        git("commit", "-qm", "Fixture source")
        revision = git("rev-parse", "HEAD").strip()
        git("tag", "v1")
        return source, revision, git

    def test_patch_worktree_reuse_verifies_diff_and_preserves_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, revision, git = self.make_source(root)
            (source / "unit.cc").write_text("intermediate\n")
            (root / "first.patch").write_text(git("diff", "--binary"))
            git("add", "unit.cc")
            (source / "unit.cc").write_text("patched\n")
            (root / "fix.patch").write_text(git("diff", "--binary"))
            git("reset", "-q", "HEAD")
            (source / "unit.cc").write_text("original\n")
            cache = root / "cache"
            cache.mkdir()
            paths = ["first.patch", "fix.patch"]
            hashes = {name: BUILD.sha256(root / name) for name in paths}
            spec = {"revision": revision, "patches": {BUILD.platform.system(): paths}}
            with (patch.object(BUILD, "ROOT", root),
                  patch.object(BUILD, "INPUTS", {"fake": spec, "patch_sha256": hashes}),
                  (root / "build.log").open("wb") as log):
                worktree, identities = BUILD.patched_source("fake", source, cache, log)
                self.assertEqual((source / "unit.cc").read_text(), "original\n")
                self.assertEqual((worktree / "unit.cc").read_text(), "patched\n")
                self.assertEqual(identities["fix.patch"], BUILD.sha256(root / "fix.patch"))
                self.assertEqual(BUILD.patched_source("fake", source, cache, log)[0], worktree)
                with patch.dict(hashes, {"first.patch": "0" * 64}):
                    with self.assertRaisesRegex(RuntimeError, "patch checksum"):
                        BUILD.patched_source("fake", source, cache, log)
                (worktree / "unit.cc").write_text("unexpected edit\n")
                with self.assertRaisesRegex(RuntimeError, "Modified or incomplete"):
                    BUILD.patched_source("fake", source, cache, log)
                self.assertEqual((worktree / "unit.cc").read_text(), "unexpected edit\n")

    def test_pristine_cache_rejects_untracked_source_injection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, revision, git = self.make_source(root)
            cache = root / "cache"
            cache.mkdir()
            spec = {"url": str(source), "revision": revision, "version": "v1",
                    "tree": git("rev-parse", "HEAD^{tree}").strip()}
            with patch.dict(BUILD.INPUTS, {"fake": spec}), (root / "build.log").open("wb") as log:
                cached = BUILD.source("fake", cache, log)
                with patch.dict(spec, {"tree": "0" * 40}):
                    with self.assertRaisesRegex(RuntimeError, "revision or tree"):
                        BUILD.source("fake", cache, log)
                (cached / "injected.cc").write_text("unexpected build input\n")
                with self.assertRaisesRegex(RuntimeError, "Modified fake source cache"):
                    BUILD.source("fake", cache, log)


class NetBSDNativeTests(unittest.TestCase):
    def test_base_refuse_headers_precede_pkgsrc_and_reject_compatibility_entrypoints(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "base-include"
            include.mkdir()
            for name in ("fuse.h", "fuse_opt.h"):
                (include / name).write_text("/* base ReFUSE fixture */\n")
            env, provenance = BUILD.netbsd_refuse_environment(root / "build", {
                "PKG_CONFIG_PATH": "/existing/pkgconfig", "LDFLAGS": "-Wl,-zrelro"}, include)
            self.assertTrue(env["PKG_CONFIG_PATH"].startswith(str(root / "build/refuse-pkgconfig") + ":"))
            pc = (root / "build/refuse-pkgconfig/fuse.pc").read_text()
            self.assertIn("Cflags: -Wp,-I,", pc)
            self.assertIn("-lrefuse -lpuffs -lutil", pc)
            self.assertNotIn("-lfuse", pc)
            self.assertIn("/usr/pkg/lib", env["LDFLAGS"])
            for name in ("fuse.h", "fuse_opt.h"):
                self.assertEqual((root / "build/refuse-include" / name).read_text(), '#include "' + str(include / name) + '"\n')
            self.assertEqual(2, len(provenance["headers"]))
        BUILD.netbsd_refuse_symbols(" U __fuse_main\n U fuse_get_context\n")
        for symbols in (" U fuse_main_real_v26\n", " U __fuse_main\n U fuse_main_real\n"):
            with self.assertRaisesRegex(RuntimeError, "base ReFUSE API29"):
                BUILD.netbsd_refuse_symbols(symbols)

    def test_native_notice_cache_preserves_reviewed_bytes_and_rejects_mutation(self):
        import hashlib
        import io
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = b"native dependency copyright and license\n"
            checksum = hashlib.sha256(data).hexdigest()
            spec = {"url": "https://example.invalid/v{version}/LICENSE", "sha256": checksum}
            cache, target = root / "cache", root / "notices/LICENSE"
            with (patch.dict(BUILD.INPUTS["notices"], {"fixture": spec}),
                  patch.object(BUILD.urllib.request, "urlopen", side_effect=[io.BytesIO(data), io.BytesIO(data)]) as download):
                result = BUILD.native_notice("fixture", "1.0", cache, target)
                self.assertEqual(data, target.read_bytes())
                self.assertEqual(checksum, result["sha256"])
                BUILD.native_notice("fixture", "1.0", cache, target)
                self.assertEqual(1, download.call_count)
                next(cache.iterdir()).write_bytes(b"changed")
                with self.assertRaisesRegex(RuntimeError, "cache differs"):
                    BUILD.native_notice("fixture", "1.0", cache, target)
                updated = BUILD.native_notice("fixture", "1.1", cache, target)
                self.assertEqual(updated["source"], "https://example.invalid/v1.1/LICENSE")
                self.assertEqual(2, download.call_count)

    def test_native_closure_notices_include_header_only_packages_without_bundling_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            include.mkdir()
            for name in ("fuse.h", "fuse_opt.h"):
                (include / name).write_bytes(b"/* Copyright fixture. Redistribution permitted. */\n#ifndef FIXTURE\n")
            binary = root / "cryfs"
            linked = "\t-lrefuse.2 => /usr/lib/librefuse.so.2\n\t-lboost.1 => /usr/pkg/lib/libboost.so.1\n\t-lspdlog.1 => /usr/pkg/lib/libspdlog.so.1\n\t-lfmt.12 => /usr/pkg/lib/libfmt.so.12\n"
            owners = {"/usr/pkg/lib/libboost.so.1": "boost-libs-1.92.0", "/usr/pkg/lib/libspdlog.so.1": "spdlog-1.17.0", "/usr/pkg/lib/libfmt.so.12": "fmtlib-12.2.0", "/usr/pkg/include/boost/version.hpp": "boost-headers-1.92.0", "/usr/pkg/include/range/v3/all.hpp": "range-v3-0.10.0nb1"}
            def capture(argv, cwd):
                if argv[0] == "ldd":
                    return linked
                if argv[1] == "-Fe":
                    return owners[argv[2]]
                owner = argv[2]
                license_name = "mit" if owner.startswith(("spdlog-", "fmtlib-")) else "boost-license"
                return f"Information for {owner}:\nLICENSE={license_name}\nPKGPATH=devel/fixture\n"
            def notice(name, version, cache, destination):
                self.assertIn(name, BUILD.INPUTS["notices"])
                self.assertNotIn("nb", version)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(name)
                return {"source": "fixture", "sha256": "0" * 64, "notice": "LICENSE"}
            with patch.object(BUILD, "capture", side_effect=capture), patch.object(BUILD, "native_notice", side_effect=notice):
                observed, packages = BUILD.netbsd_runtime_packages(binary, root, root / "notices", include)
                self.assertEqual(linked, observed)
                self.assertEqual(5, len(packages))
                self.assertEqual(3, sum(bool(p["libraries"]) for p in packages))
                self.assertEqual(2, sum(bool(p["headers"]) for p in packages))
                self.assertTrue((root / "notices/NetBSD-base-ReFUSE/fuse.h.notice").is_file())
                linked += "\t-lfuse.2 => /usr/pkg/lib/libfuse.so.2\n"
                with self.assertRaisesRegex(RuntimeError, "base ReFUSE"):
                    BUILD.netbsd_runtime_packages(binary, root, root / "rejected", include)

    def test_native_netbsd_patch_does_not_change_other_os_input_sets(self):
        self.assertEqual(BUILD.selected_patches("cryfs", "NetBSD"), ["native/folder/cryfs/fsyncdir.patch", "native/folder/cryfs/netbsd-platform.patch"])
        self.assertEqual(BUILD.selected_patches("cryfs", "FreeBSD"), [])

class OpenBSDNativeTests(unittest.TestCase):
    def test_native_recipe_preserves_real_base_fuse_and_root_mount_contract(self):
        calls = []
        def capture(argv, cwd):
            return "2.8.0" if argv[:2] == ["pkg-config", "--modversion"] else "OpenBSD clang 22"
        with patch.object(BUILD.shutil, "which", return_value="/trusted/tool"), patch.object(BUILD, "capture", side_effect=capture), patch.object(BUILD, "run", side_effect=lambda argv, *rest: calls.append(argv)):
            binary, manifest = BUILD.build_openbsd_cryfs(Path("/native/source"), 1, None, {})
        self.assertEqual(Path("/native/source/build/OpenBSD/src/cryfs-cli/cryfs"), binary)
        self.assertEqual("root", manifest["native_build"]["privilege"])
        self.assertEqual("OpenBSD base FUSE", manifest["native_build"]["fuse_provider"])
        self.assertEqual({"privilege": "root", "source_kind": "directory", "native_unveil_protocol": 1}, manifest["runtime"])
        self.assertIn("-DCMAKE_SKIP_RPATH=TRUE", calls[1])
        self.assertIn("-DCRYFS_UPDATE_CHECKS=OFF", calls[1])
        self.assertNotIn("-D__linux__", " ".join(calls[1]))
        self.assertEqual(["native/folder/cryfs/fsyncdir.patch", "native/folder/cryfs/openbsd-platform.patch"], BUILD.selected_patches("cryfs", "OpenBSD"))
        self.assertEqual([], BUILD.selected_patches("cryfs", "FreeBSD"))

    def test_native_package_closure_retains_base_isc_and_pinned_pkg_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            include.mkdir()
            for name in ("fuse.h", "fuse_common.h", "fuse_opt.h"):
                (include / name).write_bytes(b"/* Copyright fixture. Permission to use, copy granted. */\n#ifndef FIXTURE\n")
            libraries = ["/usr/local/lib/libboost_filesystem-mt.so.27.0", "/usr/local/lib/libspdlog.so.2.1", "/usr/local/lib/libfmt.so.2.1"]
            linked = "\n".join("0 1 rlib 0 1 0 " + path for path in [*libraries, "/usr/lib/libfuse.so.4.0"])
            owners = {libraries[0]: "boost-1.91.0p1v0", libraries[1]: "spdlog-1.17.0", libraries[2]: "fmt-11.2.0p0", "/usr/local/include/boost/version.hpp": "boost-1.91.0p1v0", "/usr/local/include/range/v3/all.hpp": "range-v3-0.12.0p0"}
            def capture(argv, cwd):
                if argv[0] == "ldd":return linked
                if argv[0] == "readelf":return "(NEEDED) [libfuse.so.4.0]" if argv[-1].endswith("cryfs") else "(SONAME) [libfuse.so.4.0]"
                if argv[1:3] == ["-q", "-E"]:return owners[argv[3]]
                if argv[1] == "-E":return argv[2] + ": " + owners[argv[2]] + "\nPackage description\n"
                return "Information for inst:" + argv[2] + "\n\nPacking-list:\n@name " + argv[2] + "\n@comment pkgpath=devel/fixture ftp=yes\n"
            def notice(name, version, cache, destination):
                self.assertIn(name, BUILD.INPUTS["notices"])
                self.assertNotIn("p", version)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(name)
                return {"source": "fixture", "sha256": "0" * 64}
            with patch.object(BUILD, "capture", side_effect=capture), patch.object(Path, "resolve", return_value=Path("/usr/lib/libfuse.so.4.0")), patch.object(BUILD, "sha256", return_value="a" * 64), patch.object(BUILD, "native_notice", side_effect=notice):
                observed, packages, host = BUILD.openbsd_runtime_packages(root / "cryfs", root, root / "notices", include)
            self.assertEqual(linked, observed)
            self.assertEqual(4, len(packages))
            self.assertEqual(3, sum(bool(p["libraries"]) for p in packages))
            self.assertEqual(2, sum(bool(p["headers"]) for p in packages))
            self.assertEqual("/usr/lib/libfuse.so.4.0", host["path"])
            self.assertEqual("a" * 64, host["sha256"])
            self.assertEqual(3, len(list((root / "notices/OpenBSD-base-FUSE").glob("*.notice"))))
            self.assertFalse((root / "notices/libfuse.so.4.0").exists())

    def test_native_build_rejects_nonbase_fuse_before_package_publication(self):
        with patch.object(BUILD, "capture", return_value="0 1 rlib 0 1 0 /usr/local/lib/libfuse.so.2"):
            with self.assertRaisesRegex(RuntimeError, "base FUSE"):
                BUILD.openbsd_runtime_packages(Path("/fixture/cryfs"), Path("/fixture"), Path("/fixture/notices"))


if __name__ == "__main__":
    unittest.main()
