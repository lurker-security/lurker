import ast
import json
import subprocess
import sys
import unittest

from lurker_lab.suites.macos.macos_mutation import ROOT_MUTATE


class FixedMacLifecycleControls(unittest.TestCase):
    def test_program_uses_only_apple_python39_standard_library_and_fixed_os_tools(self):
        tree = ast.parse(ROOT_MUTATE, feature_version=(3, 9))
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imports.update(node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom))
        self.assertEqual(imports, {'json', 're', 'pathlib', 'os', 'grp', 'stat', 'tempfile', 'hashlib', 'subprocess', 'sys', 'fcntl', 'pwd', 'shutil'})
        self.assertNotIn('import lurker_lab', ROOT_MUTATE)
        self.assertNotIn('kill(', ROOT_MUTATE)
        self.assertIn("'/usr/bin/ditto'", ROOT_MUTATE)

    def test_recovery_preserves_an_independent_global_installation(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from lurker_lab.suites.macos.macos_mutation import global_baseline

        with TemporaryDirectory() as directory:
            prefix = Path(directory) / "private"
            prefix.mkdir()
            command = Path(directory) / "independent"
            initial = {"paths": {str(command): {"kind": "absent"}}}
            current = {"paths": {str(command): {"kind": "directory"}}}
            with self.assertRaisesRegex(ValueError, "changed"):
                global_baseline(initial, current, prefix, None)
            self.assertEqual(global_baseline(initial, current, prefix, "after"), current)
            command.symlink_to(prefix / "test-cli")
            with self.assertRaisesRegex(ValueError, "private"):
                global_baseline(initial, {"paths": {str(command): {"kind": "symlink"}}}, prefix, "after")

    def test_invalid_control_messages_fail_without_a_native_action(self):
        for raw in (b'{}', b'{"action":"remove","action":"restore"}', b'{"schema":Infinity}'):
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', ROOT_MUTATE], input=raw, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            value = json.loads(result.stdout)
            self.assertEqual(value['schema'], 1)
            self.assertTrue(value['uncertain'])
