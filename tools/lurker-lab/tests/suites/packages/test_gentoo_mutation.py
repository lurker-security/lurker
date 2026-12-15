import ast
import json
import subprocess
import sys
import unittest

from lurker_lab.suites.packages.gentoo_mutation import ROOT_MUTATE
from lurker_lab.suites.packages.gentoo_reconcile import ROOT_RECONCILE


class GentooMutationControls(unittest.TestCase):
    program = ROOT_MUTATE

    def test_fixed_lifecycle_uses_only_standard_library_imports_and_python_311_syntax(self):
        tree = ast.parse(self.program, feature_version=(3, 11))
        allowed = {'datetime', 'fcntl', 'hashlib', 'json', 'os', 'pathlib', 'platform', 'pwd', 're', 'shutil', 'stat', 'subprocess', 'sys', 'tarfile', 'tempfile', 'time'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertTrue(all(value.name.split('.')[0] in allowed for value in node.names))
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertIn(node.module.split('.')[0], allowed)

    def test_unknown_actions_duplicate_fields_and_invalid_identities_are_refused_without_native_commands(self):
        request = {'schema': 1, 'action': 'unexpected', 'attempt': 'a'*32, 'transaction': 'b'*32, 'lock': {}}
        for data in (b'{}', b'{"schema":1,"schema":1}', json.dumps(request).encode(),
                     json.dumps({**request, 'action': 'install', 'attempt': '../escape'}).encode()):
            with self.subTest(data=data):
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', self.program], input=data, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, b'')
                self.assertTrue(json.loads(result.stdout)['uncertain'])


class GentooReconciliationControls(GentooMutationControls):
    program = ROOT_RECONCILE
