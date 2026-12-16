import ast
import subprocess
import sys
import unittest

from lurker_lab.suites.packages.gentoo_prepare import ROOT_PREPARE


class GentooPreparationControls(unittest.TestCase):
    def test_preparation_source_is_standalone_and_uses_only_native_standard_library_imports(self):
        tree = ast.parse(ROOT_PREPARE, feature_version=(3, 11))
        allowed = {'datetime', 'fcntl', 'hashlib', 'json', 'os', 'pathlib', 'platform', 'pwd', 're', 'shutil', 'stat', 'subprocess', 'sys', 'tarfile', 'tempfile', 'time'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertTrue(all(value.name.split('.')[0] in allowed for value in node.names))
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertIn(node.module.split('.')[0], allowed)

    def test_untrusted_requests_fail_without_starting_a_native_command_or_importing_the_tool_package(self):
        for data in (b'{}', b'{"schema":1,"schema":1}', b'[]', b'x' * (2*1024**2+1)):
            with self.subTest(bytes=len(data)):
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', ROOT_PREPARE], input=data, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, b'')
                self.assertIn(b'"uncertain": true', result.stdout)
