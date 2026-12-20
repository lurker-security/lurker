from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import Host
from lurker_lab.environment import sdks
from lurker_lab.environment.tool_aliases import prepare


class ToolAliasTests(unittest.TestCase):
    def test_configured_names_and_repeat_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host = SimpleNamespace(tools={"make": "/usr/pkg/bin/gmake", "openssl": "/usr/local/bin/eopenssl"})
            changes, result, aliases = prepare(host, root, root, apply=True)
            self.assertEqual(len(changes), 1)
            self.assertEqual(result["status"], "ready")
            self.assertEqual((Path(aliases) / "openssl").readlink(), Path("/usr/local/bin/eopenssl"))
            changes, result, aliases = prepare(host, root, root, apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(result["status"], "ready")

    def test_apply_replaces_old_private_crypto_aliases_with_installed_or_configured_tools(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            previous = SimpleNamespace(tools={"openssl": "/old/bin/openssl", "gpg": "/old/bin/gpg"})
            _, _, aliases = prepare(previous, root, root, apply=True)
            host = Host("debian", "local", {}, {"openssl": "/configured/openssl"}, 2, ())
            for module in (sdks.uv_sdk, sdks.rust_sdk, sdks.go_sdk, sdks.java_sdk, sdks.dragonfly_sdk,
                           sdks.direnv_sdk, sdks.age_sdk):
                stack.enter_context(patch.object(module, "prepare", return_value=({}, [], [])))
            resolve = stack.enter_context(patch.object(sdks, "resolve_tool", return_value="/usr/bin/gpg"))
            selected, _, _, _ = sdks.prepare(host, None, {}, root, root, apply=True, select_python=False)
            resolve.assert_called_once()
            _, result, _ = prepare(selected, root, root, apply=True)
            self.assertEqual(result["status"], "ready")
            self.assertEqual((Path(aliases) / "openssl").readlink(), Path("/configured/openssl"))
            self.assertEqual((Path(aliases) / "gpg").readlink(), Path("/usr/bin/gpg"))

    def test_foreign_aliases_are_preserved_and_verify_is_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host = SimpleNamespace(tools={"make": "/usr/pkg/bin/gmake"})
            changes, result, aliases = prepare(host, root, root, apply=False)
            self.assertEqual(result["status"], "blocked")
            self.assertFalse(Path(aliases).exists())
            Path(aliases).mkdir(mode=0o700)
            (Path(aliases) / "make").write_text("operator-owned file")
            changes, result, aliases = prepare(host, root, root, apply=True)
            self.assertEqual(result["status"], "blocked")
            self.assertEqual(changes, [])
            self.assertEqual((Path(aliases) / "make").read_text(), "operator-owned file")


if __name__ == "__main__":
    unittest.main()
