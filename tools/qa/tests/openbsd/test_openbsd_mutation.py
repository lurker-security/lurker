import ast
import json
import platform
import subprocess
import unittest

from lurker_lab.common.records import json_bytes
from lurker_lab.common.openbsd_guard import administrator_python
from lurker_lab.suites.openbsd.openbsd_mutation import ROOT_MUTATE


class OpenbsdLifecycleProgramControls(unittest.TestCase):
    def test_fixed_lifecycle_has_no_product_or_user_package_imports(self):
        tree = ast.parse(ROOT_MUTATE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertTrue(imports <= {'base64', 'gzip', 'hashlib', 'json', 'platform', 're', 'stat', 'tarfile', 'pathlib', 'ctypes',
                                    'os', 'pwd', 'tempfile', 'subprocess', 'time', 'datetime', 'fcntl', 'sys'})
        self.assertNotIn('extractall', ROOT_MUTATE)
        self.assertNotIn('os.kill', ROOT_MUTATE)
        self.assertNotIn('shutil.rmtree', ROOT_MUTATE)


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native isolated OpenBSD Python is required')
class NativeOpenbsdLifecycleProtocolControls(unittest.TestCase):
    def test_invalid_schema_action_attempt_or_owner_fails_without_starting_an_action(self):
        valid = {'schema': 1, 'action': 'install', 'transaction': 'a'*32, 'attempt': 'b'*32, 'lock': {}}
        for packet in ({}, valid | {'schema': True}, valid | {'action': 'erase-all'}, valid | {'attempt': '../unsafe'}, valid):
            with self.subTest(packet=packet):
                result = subprocess.run([administrator_python(), '-I', '-S', '-B', '-c', ROOT_MUTATE], input=json_bytes(packet),
                                        capture_output=True, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=10)
                value = json.loads(result.stdout)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(value['uncertain'])
                self.assertNotIn('retained', value)
                self.assertEqual(result.stderr, b'')
