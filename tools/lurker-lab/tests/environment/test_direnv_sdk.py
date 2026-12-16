from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.environment.direnv_sdk import prepare


class DirenvTests(unittest.TestCase):
    def test_verified_binary_install_is_idempotent(self):
        host = load_site(Path(__file__).resolve().parents[3] / "common/examples/site.toml").hosts["gentoo"]
        host = replace(host, tools={})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "input"
            binary.write_bytes(b"#!/bin/sh\nprintf '2.38.2\\n'\n")
            source = {"version": "2.38.2", "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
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
