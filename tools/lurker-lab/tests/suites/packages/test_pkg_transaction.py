import ast
import io
import os
from unittest.mock import patch
import unittest

from lurker_lab.suites.packages.pkg_transaction import ROOT_PREPARE


class ProtectedPkgProgramTests(unittest.TestCase):
    def test_preparation_has_only_fixed_readonly_native_package_queries(self):
        tree = ast.parse(ROOT_PREPARE)
        commands = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertNotIn("add", commands)
        self.assertNotIn("delete", commands)
        self.assertIn("/usr/local/sbin/pkg", commands)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertFalse(any(name and name.startswith("lurker") for name in imports))

    @unittest.skipIf(os.geteuid() == 0, "control requires the non-root build login")
    def test_preparation_refuses_a_nonadministrator_before_any_journal_change(self):
        packet = b'{"schema":1,"action":"prepare","transaction":"fixture","lock":{},"candidate":{}}'
        stdin = type("Input", (), {"buffer": io.BytesIO(packet)})()
        with patch("sys.stdin", stdin), patch("sys.stdout", new_callable=io.StringIO) as output:
            with self.assertRaises(SystemExit) as result:
                exec(compile(ROOT_PREPARE, "fixed-pkg-prepare", "exec"), {})
        self.assertEqual(result.exception.code, 1)
        self.assertIn("invalid administrator PKG preparation", output.getvalue())
