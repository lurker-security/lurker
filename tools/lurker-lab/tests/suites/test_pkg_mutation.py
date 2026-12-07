import ast
import io
from unittest.mock import patch
import unittest

from lurker_lab.suites.pkg_mutation import ROOT_MUTATE


class NativePkgMutationProgramTests(unittest.TestCase):
    def test_program_has_no_user_import_or_process_termination_operation(self):
        tree = ast.parse(ROOT_MUTATE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertFalse(any(name and name.startswith("lurker") for name in imports))
        methods = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(methods & {"kill", "terminate", "killpg"})
        commands = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertIn("add", commands)
        self.assertIn("delete", commands)
        self.assertNotIn("upgrade", commands)

    def test_unknown_action_is_rejected_before_access_to_a_root_journal(self):
        packet = b'{"schema":1,"action":"erase","transaction":"fixture","lock":{}}'
        stdin = type("Input", (), {"buffer": io.BytesIO(packet)})()
        with patch("os.geteuid", return_value=0), patch("sys.stdin", stdin), patch("sys.stdout", new_callable=io.StringIO) as output:
            with self.assertRaises(SystemExit) as result:
                exec(compile(ROOT_MUTATE, "fixed-pkg-mutation", "exec"), {})
        self.assertEqual(result.exception.code, 1)
        self.assertIn("unknown native PKG action", output.getvalue())
