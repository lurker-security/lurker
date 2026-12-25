import ast
import json
import subprocess
import sys
import unittest

from lurker_lab.suites.macos.macos_fixed import BASE_SOURCE
from lurker_lab.suites.macos.macos_prepare import ROOT_PREPARE


class MacProtectedInputControls(unittest.TestCase):
    def test_fixed_program_is_python39_standard_library_only(self):
        tree = ast.parse(ROOT_PREPARE, feature_version=(3, 9))
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
        self.assertEqual(imports, {'json', 're', 'pathlib', 'os', 'grp', 'stat', 'tempfile', 'hashlib', 'subprocess', 'sys', 'fcntl', 'pwd'})
        self.assertIn('def copy_app_files(', BASE_SOURCE)
        self.assertNotIn('import lurker_lab', ROOT_PREPARE)

    def test_invalid_or_ambiguous_requests_fail_before_any_administrator_mutation(self):
        for raw in (b'{}', b'{"schema":1,"schema":2}', b'{"schema":NaN}'):
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', ROOT_PREPARE], input=raw, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            value = json.loads(result.stdout)
            self.assertEqual(value['schema'], 1)
            self.assertFalse(value['ready'])
            self.assertTrue(value['uncertain'])
