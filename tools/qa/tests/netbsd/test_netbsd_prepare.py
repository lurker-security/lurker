import ast
import inspect
import json
from pathlib import Path
import platform
import subprocess
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.netbsd.netbsd_guard import administrator_python
from lurker_lab.suites.netbsd.netbsd_prepare import ROOT_PREPARE, namespace_state, prepare_netbsd


class NetbsdPreparationControls(unittest.TestCase):
    def test_preparation_uses_only_fixed_standard_library_code(self):
        tree = ast.parse(ROOT_PREPARE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertTrue(imports <= {'hashlib', 'json', 'platform', 're', 'stat', 'tarfile', 'pathlib', 'ctypes',
                                    'os', 'pwd', 'tempfile', 'subprocess', 'time', 'datetime', 'fcntl', 'shutil', 'sys'})
        self.assertNotIn('extractall', ROOT_PREPARE)
        # Preparation queries the manager and seals bytes; it never installs.
        preparation = ast.parse(inspect.getsource(prepare_netbsd) + '\n' + inspect.getsource(namespace_state))
        commands = [node.value for node in ast.walk(preparation) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertNotIn('/usr/sbin/pkg_add', commands)
        self.assertNotIn('/usr/sbin/pkg_delete', commands)

    def state(self, result, registrations=(), conflicts=()):
        scope = {'Path': Path}
        from lurker_lab.suites.netbsd.netbsd_program import CONFLICTS
        scope['CONFLICTS'] = CONFLICTS
        exec(inspect.getsource(namespace_state), scope)
        with patch.object(Path, 'glob', return_value=[Path(value) for value in registrations]), \
                patch('os.path.lexists', side_effect=lambda value: value in conflicts):
            return scope['namespace_state']('/usr/pkg/pkgdb', lambda argv: result)

    def test_absence_requires_native_absent_result_and_no_registration_or_payload_conflict(self):
        absent = {'exit': 1, 'stdout': '', 'stderr': ''}
        self.assertTrue(self.state(absent)['package_absent'])
        self.assertFalse(self.state(absent, ['/usr/pkg/pkgdb/lurker-0.1.0'])['package_absent'])
        self.assertEqual(self.state(absent, conflicts=['/usr/pkg/bin/lurker'])['conflicts'], ['/usr/pkg/bin/lurker'])
        for result in ({'exit': 0, 'stdout': 'lurker-0.1.0\n', 'stderr': ''},
                       {'exit': 1, 'stdout': '', 'stderr': 'database error'}, {'exit': 2, 'stdout': '', 'stderr': ''}):
            with self.subTest(result=result):
                self.assertFalse(self.state(result)['package_absent'])


@unittest.skipUnless(platform.system() == 'NetBSD', 'native isolated NetBSD Python is required')
class NativeNetbsdPreparationProtocolControls(unittest.TestCase):
    def test_invalid_requests_fail_before_machine_lock_or_filesystem_mutation(self):
        for packet in ({}, {'schema': True, 'action': 'prepare', 'transaction': 'a'*32, 'lock': {}, 'candidate': {}},
                       {'schema': 1, 'action': 'install', 'transaction': 'a'*32, 'lock': {}, 'candidate': {}},
                       {'schema': 1, 'action': 'prepare', 'transaction': '../unsafe', 'lock': {}, 'candidate': {}}):
            with self.subTest(packet=packet):
                result = subprocess.run([administrator_python(), '-I', '-S', '-B', '-c', ROOT_PREPARE], input=json_bytes(packet),
                                        capture_output=True, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=10)
                value = json.loads(result.stdout)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(value['uncertain'])
                self.assertNotIn('retained', value)
                self.assertEqual(result.stderr, b'')
