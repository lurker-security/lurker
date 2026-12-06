import subprocess
import unittest
from unittest.mock import patch

from lurker_lab.environment.rust_sdk import active_toolchain, prepare


class RustTests(unittest.TestCase):
    def test_system_rust_profile_cannot_initialize_rustup(self):
        with patch("lurker_lab.environment.rust_sdk.rust_input") as resolve:
            self.assertEqual(prepare(None, None, {"rust": "system"}, None, None, apply=True), ({}, [], []))
            resolve.assert_not_called()

    def test_active_toolchain_preserves_existing_selection(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "stable-x86_64-unknown-linux-gnu (default)\n", "")):
            self.assertEqual(active_toolchain("/user/rustup", {}), "stable-x86_64-unknown-linux-gnu")

    def test_missing_default_is_a_distinct_native_state(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "no default")):
            self.assertIsNone(active_toolchain("/user/rustup", {}))


if __name__ == "__main__":
    unittest.main()
