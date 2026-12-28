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
