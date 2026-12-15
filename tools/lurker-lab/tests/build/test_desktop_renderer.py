"""Check the source declaration independently of installed desktop QA."""

from pathlib import Path
import tomllib
import unittest


class DesktopRendererTests(unittest.TestCase):
    def test_only_software_renderer_is_enabled(self):
        workspace = Path(__file__).resolve().parents[4] / "lurker/Cargo.toml"
        slint = tomllib.loads(workspace.read_text())["workspace"]["dependencies"]["slint"]
        self.assertIs(slint["default-features"], False)
        self.assertEqual({f for f in slint["features"] if f.startswith("renderer-")}, {"renderer-software"})
