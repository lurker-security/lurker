from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.uv_sdk import prepare


class UVTests(unittest.TestCase):
    def test_existing_or_explicit_tools_are_never_replaced(self):
        for uv in (sys.executable, "/missing/uv"):
            host = SimpleNamespace(id="debian", tools={"python": sys.executable, "uv": uv})
            with patch("lurker_lab.environment.uv_sdk.uv_input") as download:
                tools, changes, records = prepare(host, SimpleNamespace(system="Linux"), {}, None, None, apply=True)
            download.assert_not_called()
            self.assertEqual(changes, [])
            self.assertEqual(tools, {"uv": uv} if uv == sys.executable else {})
            self.assertEqual(records[0]["status"], "ready" if tools else "blocked")

    def test_astral_installer_targets_the_login_account_once(self):
        host = SimpleNamespace(id="ubuntu", tools={})
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            installer = home / "installer.sh"
            installer.write_text('set -eu\ntest "$UV_NO_MODIFY_PATH" = 1\nmkdir -p "$UV_INSTALL_DIR"\n'
                                 'ln -s "' + sys.executable + '" "$UV_INSTALL_DIR/uv"\n')
            uv = home / ".local/bin/uv"
            with (patch("pathlib.Path.home", return_value=home),
                  patch("lurker_lab.environment.uv_sdk.uv_input", return_value={}) as source,
                  patch("lurker_lab.environment.uv_sdk.fetch_pinned", return_value=installer),
                  patch("lurker_lab.environment.uv_sdk.resolve_tool", side_effect=[None, str(uv), str(uv)])):
                for count in (1, 0):
                    tools, changes, _ = prepare(host, SimpleNamespace(system="Linux"), {}, home, home, apply=True)
                    self.assertEqual(tools, {"uv": str(uv)})
                    self.assertEqual(len(changes), count)
            source.assert_called_once()
