from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.go_sdk import prepare, suitable


class GoTests(unittest.TestCase):
    def test_native_version_is_checked_against_builder_minimum(self):
        self.assertTrue(suitable({"exit": 0, "version": "go version go1.27.4 linux/amd64"}))
        self.assertFalse(suitable({"exit": 0, "version": "go version go1.24.9 linux/amd64"}))
        self.assertFalse(suitable({"exit": 1, "version": "go version go1.27.4 linux/amd64"}))

    def test_configured_old_compiler_is_reported_without_replacement(self):
        host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["debian"]
        host = replace(host, tools={"go": "/configured/go"})
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.go_sdk.observe", return_value={"exit": 0, "version": "go1.24.0"}), \
             patch("lurker_lab.environment.go_sdk.go_input") as resolve:
            tools, changes, records = prepare(host, None, {}, directory, directory, apply=True)
        self.assertEqual(tools, {})
        self.assertEqual(changes, [])
        self.assertEqual(records[0]["status"], "blocked")
        resolve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
