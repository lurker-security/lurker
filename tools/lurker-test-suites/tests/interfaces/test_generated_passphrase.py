import base64
from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import unittest

from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.generated_passphrase import generated_passphrase_valid
from lurker_lab.suites.interfaces.terminal import execute_terminal
from lurker_lab.suites.interfaces.terminal_worker import WITHHELD_LOG, output_options


class GeneratedPassphraseTests(unittest.TestCase):
    def test_only_one_canonical_urlsafe_32_byte_value_is_valid(self):
        encoded = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=")
        for newline in (b"\n", b"\r\n"):
            self.assertTrue(generated_passphrase_valid(encoded + newline))
        for data in (encoded, encoded + b"=\n", encoded[:-1] + b"\n", encoded + b"x\n",
                     b"prefix " + encoded + b"\n", encoded + b"\n\n", encoded + b"\r\r\n",
                     b"+" * 43 + b"\n", b"A" * 42 + b"B\n"):
            with self.subTest(data=data):
                self.assertFalse(generated_passphrase_valid(data))

    def test_custom_profiles_require_exact_sets_length_and_one_line(self):
        sample = b"Ab1! " * 3 + b" "
        for profile, value in (("generated-digits", b"5"), ("generated-length", b"-_" * 2048),
                               ("generated-mixed", sample)):
            self.assertTrue(generated_passphrase_valid(value + b"\r\n", profile))
            for bad in (value[:-1], value + b"X", value + b"\n", b"\x00" * len(value)):
                self.assertFalse(generated_passphrase_valid(bad + b"\n", profile))
        for char in (b"A", b"b", b"1", b"!", b" "):
            self.assertFalse(generated_passphrase_valid(sample.replace(char, b"9" if char != b"1" else b"!") + b"\n",
                                                        "generated-mixed"))

    def test_profile_cannot_enable_public_or_arbitrary_capture(self):
        for withhold, profile in ((False, "generated-passphrase"), (True, "arbitrary"), (True, True)):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                output_options(withhold, {}, profile)

    def test_native_secret_capture_publishes_only_the_boolean_format_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            archive = base / "tools.zip"
            packaged = package_tools(archive)
            encoded = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=")
            private = base / "private-value"
            private.write_bytes(encoded + b"\n")
            for name, extra, expected in (("valid", "", True), ("invalid", ";print('extra')", False)):
                root = base / name
                result = execute_terminal(
                    [sys.executable, "-c", "import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())" + extra,
                     str(private)], base, {"HOME": str(base), "PATH": "/usr/bin:/bin"}, root, 5,
                    utc_text(utc_now() + timedelta(seconds=15)), prompts=[], credentials=[], python=sys.executable,
                    tools_archive=archive, tools_sha256=packaged["sha256"], withhold_output=True,
                    output_profile="generated-passphrase")
                self.assertEqual((result["status"], result["exit"], result["retained"]), ("completed", 0, False))
                self.assertIs(result["generated_passphrase_valid"], expected)
                self.assertEqual(Path(result["log"]).read_bytes(), WITHHELD_LOG)
                for path in root.rglob("*"):
                    if path.is_file():
                        self.assertNotIn(encoded, path.read_bytes())


if __name__ == "__main__":
    unittest.main()
