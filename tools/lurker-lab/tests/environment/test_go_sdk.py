from dataclasses import replace
from pathlib import Path
import io
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.downloads import extract_sdk
from lurker_lab.common.source import private_directory
from lurker_lab.environment.go_sdk import prepare, suitable


class GoTests(unittest.TestCase):
    def test_verified_completed_extraction_can_finish_after_an_interruption(self):
        host = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml").hosts["debian"]
        host = replace(host, tools={})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "go.tar.gz"
            binary = b"#!/bin/sh\nprintf 'go version go1.27.4 linux/amd64\\n'\n"
            with tarfile.open(archive, "w:gz") as output:
                member = tarfile.TarInfo("go/bin/go")
                member.size, member.mode = len(binary), 0o755
                output.addfile(member, io.BytesIO(binary))
            parent = private_directory(root / "cache/sdks/go")
            extract_sdk(archive, parent / "1.27.4")
            with patch("lurker_lab.environment.go_sdk.resolve_tool", return_value=None), \
                 patch("lurker_lab.environment.go_sdk.go_input", return_value={"version": "1.27.4"}), \
                 patch("lurker_lab.environment.go_sdk.fetch_pinned", return_value=archive):
                tools, changes, records = prepare(host, SimpleNamespace(uid=1401), {}, root / "cache", root, apply=True)
                self.assertEqual(records[0]["status"], "ready")
                self.assertEqual(len(changes), 1)
                self.assertEqual(Path(tools["go"]).read_bytes(), binary)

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
