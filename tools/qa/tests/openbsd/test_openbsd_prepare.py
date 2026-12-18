import ast
import inspect
import json
from pathlib import Path
import platform
import subprocess
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.common.openbsd_guard import administrator_python
from lurker_lab.suites.openbsd.openbsd_prepare import ROOT_PREPARE, namespace_state, prepare_openbsd


class OpenbsdPreparationControls(unittest.TestCase):
    def test_fixed_preparation_has_only_standard_library_imports_and_no_installer_command(self):
        tree = ast.parse(ROOT_PREPARE)
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports.update(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        self.assertTrue(imports <= {'base64', 'hashlib', 'json', 'platform', 're', 'stat', 'tarfile', 'pathlib', 'gzip',
                                    'ctypes', 'os', 'pwd', 'tempfile', 'subprocess', 'time', 'datetime', 'fcntl', 'shutil', 'sys'})
        self.assertNotIn('extractall', ROOT_PREPARE)
        functions = ast.parse(inspect.getsource(prepare_openbsd)+'\n'+inspect.getsource(namespace_state))
        commands = [node.value for node in ast.walk(functions) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertNotIn('/usr/sbin/pkg_add', commands)
        self.assertNotIn('/usr/sbin/pkg_delete', commands)

    def test_both_normal_and_partial_registrations_block_initial_namespace_absence(self):
        scope = {'Path': Path, 'root_path': lambda value, directory=False: Path(value)}
        from lurker_lab.suites.openbsd.openbsd_program import CONFLICTS
        scope['CONFLICTS'] = CONFLICTS
        exec(inspect.getsource(namespace_state), scope)
        absent = {'exit': 1, 'stdout': '', 'stderr': ''}
        for registered in ([], ['/var/db/pkg/lurker-0.1.0'], ['/var/db/pkg/partial-lurker-0.1.0']):
            with patch.object(Path, 'glob', side_effect=lambda pattern: [Path(value) for value in registered if Path(value).match(pattern)]), \
                    patch('os.path.lexists', return_value=False):
                result = scope['namespace_state'](lambda argv: absent)
                self.assertEqual(result['package_absent'], not registered)


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native isolated OpenBSD Python is required')
class NativeOpenbsdPreparationProtocolControls(unittest.TestCase):
    def test_invalid_requests_fail_before_the_machine_lock_or_filesystem_mutation(self):
        for packet in ({}, {'schema': True, 'action': 'prepare', 'transaction': 'a'*32, 'lock': {}, 'candidate': {}},
                       {'schema': 1, 'action': 'install', 'transaction': 'a'*32, 'lock': {}, 'candidate': {}},
                       {'schema': 1, 'action': 'prepare', 'transaction': '../unsafe', 'lock': {}, 'candidate': {}}):
            with self.subTest(packet=packet):
                result = subprocess.run([administrator_python(), '-I', '-S', '-B', '-c', ROOT_PREPARE], input=json_bytes(packet),
                                        capture_output=True, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=10)
                self.assertEqual(result.returncode, 1)
                value = json.loads(result.stdout)
                self.assertTrue(value['uncertain'])
                self.assertNotIn('retained', value)
                self.assertEqual(result.stderr, b'')
