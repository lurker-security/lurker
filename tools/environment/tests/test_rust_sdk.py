import subprocess
import tempfile
from types import SimpleNamespace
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

    def test_new_default_tracks_the_stable_channel(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch("lurker_lab.environment.rust_sdk.resolve_tool", return_value="/user/rustup"),
            patch("lurker_lab.environment.rust_sdk.active_toolchain", return_value=None),
            patch("lurker_lab.environment.rust_sdk.rust_input", return_value={"version": "1.99.0"}),
            patch("lurker_lab.environment.rust_sdk.command") as command,
        ):
            prepare(SimpleNamespace(tools={}), None, {"rust": "rustup"}, root, root, apply=True)
        self.assertEqual([call.args[1] for call in command.call_args_list], [
            ["/user/rustup", "toolchain", "install", "stable", "--profile", "minimal"],
            ["/user/rustup", "default", "stable"],
        ])

    def test_success_without_a_toolchain_name_means_no_selection(self):
        for output in ("", "  \n"):
            with self.subTest(output=output), patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, output, "")):
                self.assertIsNone(active_toolchain("/usr/bin/rustup", {}))

    def test_missing_default_is_a_distinct_native_state(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "no default")):
            self.assertIsNone(active_toolchain("/user/rustup", {}))


if __name__ == "__main__":
    unittest.main()
