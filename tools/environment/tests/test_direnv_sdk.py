from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.direnv_sdk import DIRENV_MINIMUM, prepare


RELEASE = DIRENV_MINIMUM + ".0" if DIRENV_MINIMUM.count(".") == 1 else DIRENV_MINIMUM


class DirenvTests(unittest.TestCase):
    def test_old_debian_package_needs_a_managed_tool_unless_explicit(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["debian"]
        identity = SimpleNamespace(uid=1401)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "direnv"
            old.write_bytes(b"#!/bin/sh\nprintf '2.32.1\\n'\n")
            old.chmod(0o755)
            binary = root / "input"
            binary.write_text(f"#!/bin/sh\necho '{RELEASE}'\n")
            source = {"version": RELEASE, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
            with patch("lurker_lab.environment.direnv_sdk.resolve_tool", return_value=str(old)), \
                 patch("lurker_lab.environment.direnv_sdk.release_input", return_value=source) as resolve, \
                 patch("lurker_lab.environment.direnv_sdk.fetch_pinned", return_value=binary):
                _, changes, records = prepare(host, identity, {}, root / "cache", root, apply=False)
                self.assertEqual(records[0]["status"], "blocked")
                self.assertEqual(changes, [])
                resolve.assert_not_called()
                tools, changes, records = prepare(host, identity, {}, root / "cache", root, apply=True)
                self.assertEqual(changes[0]["before"]["version"], "2.32.1")
                self.assertEqual(records[0]["status"], "ready")
                self.assertEqual(Path(tools["direnv"]).read_bytes(), binary.read_bytes())
                self.assertEqual(prepare(host, identity, {}, root / "cache", root, apply=False), (tools, [], records))
                explicit = replace(host, tools={"direnv": str(old)})
                _, changes, records = prepare(explicit, identity, {}, root / "cache", root, apply=True)
                self.assertEqual(records[0]["status"], "blocked")
                self.assertEqual(changes, [])
                resolve.assert_called_once()

    def test_verified_binary_install_is_idempotent(self):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts["gentoo"]
        host = replace(host, tools={})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "input"
            binary.write_text(f"#!/bin/sh\necho '{RELEASE}'\n")
            source = {"version": RELEASE, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
            with patch("lurker_lab.environment.direnv_sdk.resolve_tool", return_value=None), \
                 patch("lurker_lab.environment.direnv_sdk.release_input", return_value=source) as resolve, \
                 patch("lurker_lab.environment.direnv_sdk.fetch_pinned", return_value=binary):
                tools, changes, records = prepare(host, SimpleNamespace(uid=1401), {}, root / "cache", root, apply=True)
                self.assertEqual(records[0]["status"], "ready")
                self.assertEqual(len(changes), 1)
                self.assertEqual(Path(tools["direnv"]).read_bytes(), binary.read_bytes())
                _, changes, _ = prepare(host, SimpleNamespace(uid=1401), {}, root / "cache", root, apply=True)
                self.assertEqual(changes, [])
                resolve.assert_called_once()


if __name__ == "__main__":
    unittest.main()
