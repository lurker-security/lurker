from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from lurker_lab.environment.tool_aliases import prepare


class ToolAliasTests(unittest.TestCase):
    def test_configured_names_and_repeat_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host = SimpleNamespace(tools={"make": "/usr/pkg/bin/gmake", "openssl": "/usr/local/bin/eopenssl40"})
            changes, result, aliases = prepare(host, root, root, apply=True)
            self.assertEqual(len(changes), 1)
            self.assertEqual(result["status"], "ready")
            self.assertEqual((Path(aliases) / "openssl").readlink(), Path("/usr/local/bin/eopenssl40"))
            changes, result, aliases = prepare(host, root, root, apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(result["status"], "ready")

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
