import ast
import json
from pathlib import Path
import platform
import tempfile
import subprocess
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.common.openbsd_guard import administrator_python
from lurker_lab.suites.openbsd.openbsd_mutation import MUTATION_SOURCE, ROOT_MUTATE


class OpenbsdLifecycleProgramControls(unittest.TestCase):
    def test_failed_read_only_probe_needs_a_dead_worker_and_all_command_results(self):
        scope = {}
        exec(MUTATION_SOURCE, scope)
        scope['root_path'] = lambda path, **kwargs: path
        verify = scope['verify_finished_probe']
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root/'request.json').touch()
        (root/'intent.json').write_bytes(json_bytes(dict(schema=1, worker_pid=1234, stage_before='installed')))
        listing = ['/bin/ps', '-ax', '-o', 'pid=', '-o', 'stat=', '-o', 'lstart=', '-o', 'comm=']
        for i, argv in enumerate((['/usr/sbin/pkg_info', '-m'], listing), 1):
            entry = root/f'lifecycle-query-{i}'
            entry.mkdir()
            process = dict(argv=argv, pid=100+i)
            (entry/'intent.json').write_bytes(json_bytes(dict(argv=argv)))
            (entry/'pid.json').write_bytes(json_bytes(dict(pid=100+i)))
            (entry/'process.json').write_bytes(json_bytes(process))
            (entry/'result.json').write_bytes(json_bytes(dict(process=process, exit=0)))
        with patch('os.getpgid', return_value=1234), self.assertRaisesRegex(ValueError, 'still in use'):
            verify(root)
        with patch('os.getpgid', side_effect=ProcessLookupError):
            verify(root)
            (root/'references.json').touch()
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                verify(root)
            (root/'references.json').unlink()
            (entry/'result.json').write_bytes(json_bytes(dict(process=process, exit=1)))
            with self.assertRaisesRegex(ValueError, 'unresolved'):
                verify(root)
            (entry/'result.json').unlink()
            with self.assertRaises(FileNotFoundError):
                verify(root)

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
