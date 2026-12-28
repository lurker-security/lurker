"""Compile the private macOS libdiskmgt runner against disposable POSIX children."""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest


NATIVE = Path(__file__).resolve().parents[3] / "lurker/native/macos/openzfs"


@unittest.skipUnless(os.name == "posix" and shutil.which("cc"), "requires a POSIX C compiler")
class DiskutilRunner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.runner = Path(temp.name) / "runner"
        harness = r"""
#include "lurker_diskutil.h"
int main(int argc, char **argv) {
    (void)argc;
    unsigned char *output;
    size_t size;
    int result = run_command(argv + 1, &output, &size);
    if (result) {
        fwrite(output, 1, size, stdout);
        free(output);
    } else if (output || size) {
        return 2;
    }
    if (waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD)
        return 3;
    return !result;
}
"""
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", NATIVE, "-x", "c", "-", "-o", cls.runner],
                       input="#include <stdio.h>\n" + harness, text=True, check=True)

    def launch(self, *argv, expected=0):
        proc = subprocess.run([self.runner, *argv], capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, expected, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        return proc.stdout

    def test_large_stdout_stderr_and_interleaved_data_are_consumed_before_exit(self):
        for code, expected in [
            ("os.write(1, b'x' * 2097152)", b"x" * 2097152),
            ("os.write(2, b'e' * 2097152); os.write(1, b'ok')", b"ok"),
            ("for _ in range(128):\n os.write(1, b'a\\0' * 4096); os.write(2, b'e' * 32768)", b"a\0" * 524288),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.launch(sys.executable, "-c", "import os\n" + code), expected)

    def test_never_parses_partial_or_failed_output_and_reaps_child(self):
        for code in ["pass", "print('data'); raise SystemExit(9)", "os.kill(os.getpid(), 9)",
                     "os.write(1, b'x' * (16 * 1024**2 + 1))"]:
            with self.subTest(code=code):
                self.assertEqual(self.launch(sys.executable, "-c", "import os\n" + code, expected=1), b"")
        self.assertEqual(self.launch(self.runner.parent / "missing-command", expected=1), b"")


@unittest.skipUnless(os.name == "posix" and shutil.which("cc"), "requires a POSIX C compiler")
class CreateSupervisor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.program = Path(temp.name) / "create"
        harness = r"""
#include "supervisor.h"
static int worker(int argc, char **argv) {
    if (argc < 2)
        return 8;
    signal(SIGTERM, SIG_IGN);
    if (fork() == 0) {
        puts("running");
        fflush(stdout);
        for (;;) pause();
    }
    for (;;) pause();
}
int main(int argc, char **argv) {
    return supervise(worker, argc, argv, 1, argc == 2 ? 2 : 30);
}
"""
        subprocess.run(["cc", "-Wall", "-Werror", "-I", NATIVE, "-x", "c", "-", "-o", cls.program],
                       input=harness, text=True, check=True)

    def test_preserve_child_exit_status(self):
        with subprocess.Popen([self.program], stdin=subprocess.PIPE) as proc:
            self.assertEqual(proc.wait(timeout=3), 8)

    def test_timeout_and_owner_death_stop_the_entire_owned_group(self):
        for action in ("timeout", "disconnect", "terminate"):
            args = [self.program, action] + ([] if action == "timeout" else ["long"])
            with self.subTest(action=action), subprocess.Popen(
                    args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                self.assertEqual(proc.stdout.readline(), b"running\n")
                if action == "disconnect":
                    proc.stdin.close()
                elif action == "terminate":
                    proc.terminate()
                self.assertEqual(proc.wait(timeout=6), 124)
                # An orphaned grandchild retaining either writer would prevent EOF.
                proc.stdin.close()
                proc.stdin = None
                self.assertEqual(proc.communicate(timeout=2), (b"", b"OpenZFS create cancelled or timed out\n"))


class CreatorPackage(unittest.TestCase):
    def test_creator_loads_with_only_the_build_tool_installed(self):
        with tempfile.TemporaryDirectory() as directory:
            src = Path(directory) / "tools/lurker-build/src"
            checkout = Path(__file__).resolve().parents[1] / "src"
            script = src / "backends/build-macos-openzfs.py"
            script.parent.mkdir(parents=True)
            shutil.copyfile(checkout / "backends" / script.name, script)
            shutil.copytree(checkout / "lurker_build/common", src / "lurker_build/common")
            shutil.copyfile(checkout / "lurker_build/__init__.py", src / "lurker_build/__init__.py")
            result = subprocess.run([sys.executable, "-ISB", script, "--help"], cwd=directory,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--team", result.stdout)

    def test_patches_are_the_pinned_inputs(self):
        from lurker_build.common.dependencies import inputs
        from lurker_build.common.records import sha256_file
        expected = inputs("macos-openzfs", NATIVE.parents[3])["patches"]
        self.assertEqual(expected, {item.name: sha256_file(item) for item in NATIVE.iterdir() if item.is_file()})

    def test_signature_cannot_be_weakened_by_an_arbitrary_receipt(self):
        from lurker_build.common.macos_openzfs import signature_requirement
        self.assertIn('certificate leaf[subject.OU] = "ABCDEF1234"', signature_requirement("ABCDEF1234"))
        for team in ("", None, 'X" or true', "12345678901", "abcdefghij"):
            with self.assertRaises(ValueError):
                signature_requirement(team)

    def test_only_apple_system_dylibs_can_be_loaded(self):
        from unittest.mock import patch
        from lurker_build.common import macos_openzfs as zfs
        native = {"filetype": 2, "rpaths": [], "libraries": [{"name": "/usr/lib/libSystem.B.dylib"}]}
        with patch.object(zfs, "inspect_macho", return_value=native):
            zfs.check_linkage("zpool")
            for path in ("/usr/local/zfs/lib/libzfs.dylib", "@rpath/libzfs.dylib", "/usr/lib/../../tmp/zfs"):
                native["libraries"] = [{"name": path}]
                with self.assertRaises(ValueError):
                    zfs.check_linkage("zpool")
            native.update(libraries=[{"name": "/System/Library/Frameworks/Foundation"}], rpaths=["/tmp"])
            with self.assertRaises(ValueError):
                zfs.check_linkage("zpool")


@unittest.skipUnless(os.name == "posix" and shutil.which("cc"), "requires a POSIX C compiler")
class CreatorEntry(unittest.TestCase):
    def test_driver_dylib_and_target_identity_gates_before_dispatch(self):
        from lurker_build.common.macos_openzfs import CAPABILITY
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "mach-o").mkdir()
        (root / "mach-o/dyld.h").write_text("""
static const char *library = "/usr/lib/libSystem.B.dylib";
static uint32_t _dyld_image_count(void) { return 2; }
static const char *_dyld_get_image_name(uint32_t i) { return i == 1 ? library : 0; }
""")
        (root / "libzfs.h").write_text("""
#include <string.h>
static const char *kernel = "2.4.1-p3";
static char *zfs_version_kernel(void) { return strdup(kernel); }
static const char *zfs_version_userland(void) { return "zfs-2.4.1-p3"; }
""")
        harness = r"""
#define main create_main
#include "lurker_create.c"
#undef main
int lurker_zpool_main(int argc, char **argv) { abort(); }
int main(int argc, char **argv) {
    char *check[] = {"creator", "--check", NULL};
    const char *pool = "lurker_qa_0123456789abcdef0123456789abcdef";
    if (create_main(2, check) != 0) return 1;
    library = "/usr/local/zfs/lib/libzfs.dylib";
    if (compatible()) return 2;
    library = "/usr/lib/libSystem.B.dylib";
    kernel = "2.3.1";
    if (compatible()) return 3;
    if (!target(0, pool, argv[1], argv[2])) return 4;
    if (target(0, pool, argv[1], "0:0:0")) return 5;
    if (target(1, pool, argv[1], argv[2])) return 6;
    return 0;
}
"""
        program = root / "creator"
        subprocess.run(["cc", "-Wall", "-Werror", "-I", root, "-I", NATIVE, "-x", "c", "-", "-o", program],
                       input=harness, text=True, check=True)
        backing = root / "backing"
        with backing.open("wb") as stream:
            stream.truncate(256 * 1024**2)
        backing.chmod(0o600)
        info = backing.stat()
        output = subprocess.check_output([program, backing, f"{info.st_dev}:{info.st_ino}:0"], timeout=5)
        self.assertEqual(output, CAPABILITY)
