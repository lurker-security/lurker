from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_build.common import macos_fuse as fuse


class MacFuseBuildInputs(unittest.TestCase):
    def setUp(self):
        self.target = Path("libfuse-t-1.2.9.dylib")
        self.entries = {}
        for path in (*fuse.LIB.parents, fuse.LIB, fuse.INCLUDE):
            self.entry(path, 0, stat.S_IFDIR | 0o755)
        for path in (fuse.MACFUSE, fuse.MACFUSE3, fuse.LIB / self.target):
            self.entry(path, 0, stat.S_IFREG | 0o755)
        self.entry(fuse.FUSE_T, 0, stat.S_IFLNK | 0o777)
        self.enterContext(patch.object(Path, "lstat", autospec=True, side_effect=self.entries.__getitem__))
        self.enterContext(patch.object(Path, "readlink", autospec=True, side_effect=lambda path: self.target))
        self.enterContext(patch.object(fuse.os, "getuid", return_value=703))
        self.euid = self.enterContext(patch.object(fuse.os, "geteuid", return_value=703))
        self.isfile = self.enterContext(patch.object(Path, "is_file", autospec=True, return_value=True))
        self.signature = self.enterContext(patch.object(fuse.subprocess, "run")).return_value
        self.signature.returncode = 0

    def test_only_native_macfuse_can_build_without_the_pinned_installer(self):
        sdk = fuse.inputs("macos-filesystems")["macfuse_sdk"]
        with patch.object(Path, "is_symlink", return_value=False), patch.object(fuse, "sha256_file") as digest:
            self.assertIsNone(fuse.macfuse_sdk_package())
            digest.assert_not_called()
            self.signature.returncode = 3
            digest.return_value = "wrong"
            row = fuse.build_capability()
            self.assertEqual(row["status"], "blocked")
            self.assertIn(str(fuse.MACFUSE3), row["action"])
            self.assertIn(sdk["pkg_sha256"], row["action"])
            digest.return_value = sdk["pkg_sha256"]
            self.assertEqual(fuse.macfuse_sdk_package().name, f"macFUSE {sdk['version']}.pkg")
            self.assertEqual(fuse.build_capability()["status"], "ready")
            digest.reset_mock()
            runtime = fuse.runtime_capability()
            digest.assert_not_called()
            self.assertEqual(runtime["status"], "blocked")
            self.assertEqual(runtime["observed"]["codesign_exit"], 3)
            self.assertIn(str(fuse.MACFUSE3), runtime["action"])
            self.assertIn("macFUSE after FUSE-T", runtime["action"])

    def test_runtime_verifies_the_installed_library_against_the_guardian_requirement(self):
        requirement = '-R=identifier libfuse3 and anchor apple generic and certificate leaf[subject.OU] = "3T5GSNBU6W"'
        with patch.object(fuse.subprocess, "run", return_value=self.signature) as verify:
            runtime = fuse.runtime_capability()
        verify.assert_called_once_with(["/usr/bin/codesign", "--verify", requirement,
                                        Path("/usr/local/lib/libfuse3.4.dylib")], capture_output=True, timeout=10)
        self.assertEqual(runtime["id"], "macos.macfuse3-runtime")
        self.assertEqual(runtime["status"], "ready")
        self.assertEqual(runtime["action"], "")

    def test_unavailable_or_timed_out_codesign_blocks_runtime_verification(self):
        for error in (FileNotFoundError("codesign missing"), subprocess.TimeoutExpired("codesign", 10)):
            with self.subTest(error=error), patch.object(fuse.subprocess, "run", side_effect=error):
                runtime = fuse.runtime_capability()
                self.assertEqual(runtime["status"], "blocked")
                self.assertEqual(runtime["observed"]["error"], str(error))
                self.assertIn("codesign", runtime["action"])

    def test_missing_native_headers_or_package_metadata_block_before_compilation(self):
        for missing in (fuse.INCLUDE / "fuse3/fuse.h", fuse.LIB / "pkgconfig/fuse-t.pc"):
            self.isfile.side_effect = lambda path: path != missing
            row = fuse.build_capability()
            self.assertEqual(row["status"], "blocked")
            self.assertIn(str(missing), row["action"])

    def entry(self, path, uid, mode):
        self.entries[path] = SimpleNamespace(st_uid=uid, st_gid=20, st_mode=mode)

    def test_root_and_login_owned_directories(self):
        for uid in (0, 703):
            for path in (fuse.LIB, fuse.INCLUDE):
                self.entry(path, uid, stat.S_IFDIR | 0o755)
            self.assertEqual(fuse.build_capability()["status"], "ready")
        self.euid.return_value = 0
        self.assertEqual(fuse.build_capability()["status"], "blocked")

    def test_bad_directory_reports_actual_and_expected_ownership_and_mode(self):
        for path in (fuse.LIB, fuse.INCLUDE):
            for uid, mode in ((501, 0o755), (703, 0o775), (0, 0o777)):
                with self.subTest(path=path, uid=uid, mode=mode):
                    self.entry(path, uid, stat.S_IFDIR | mode)
                    row = fuse.build_capability()
                    self.assertEqual(row["status"], "blocked")
                    for detail in (str(path), f"uid {uid}", f"{mode:04o}", "uid 0 or 703", "write bits"):
                        self.assertIn(detail, row["action"])
            self.entry(path, 0, stat.S_IFDIR | 0o755)

    def test_exception_never_extends_to_ancestors_libraries_or_aliases(self):
        for path in (fuse.LIB.parent, fuse.MACFUSE, fuse.MACFUSE3, fuse.FUSE_T, fuse.LIB / self.target):
            with self.subTest(path=path):
                self.entries[path].st_uid = 703
                self.assertIn(str(path), fuse.build_capability()["action"])
                self.entries[path].st_uid = 0
        self.entries[fuse.MACFUSE].st_mode |= 0o020
        self.assertEqual(fuse.build_capability()["status"], "blocked")

    def test_linked_directory_redirected_alias_and_chained_alias_are_rejected(self):
        for path in (fuse.LIB, fuse.INCLUDE, fuse.LIB / self.target):
            with patch.object(self.entries[path], "st_mode", stat.S_IFLNK | 0o755):
                self.assertEqual(fuse.build_capability()["status"], "blocked")
        for self.target in (Path("/tmp/libfuse-t-1.2.9.dylib"), fuse.MACFUSE):
            self.assertEqual(fuse.build_capability()["status"], "blocked")
