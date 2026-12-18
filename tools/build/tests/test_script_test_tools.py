"""Source-test tool selection controls; no application or storage qualification."""

import os
from pathlib import Path
import platform
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.build.script_test_tools import script_test_environment


class Blocked(Exception):
    pass


class SourceTestToolControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.log = self.root / 'version.log'
        self.log.write_bytes(b'GNU patch 2.8\n')
        self.inputs = SimpleNamespace(source=self.root / 'product', environment={'PATH': '/usr/bin:/bin', 'HOME': str(self.root)})
        self.case = SimpleNamespace(recipe={'host': 'freebsd'}, work=self.root, retained=[],
            operation=Mock(return_value={'status': 'completed', 'exit': 0, 'retained': False, 'log': str(self.log)}),
            add_evidence=Mock(), block=Mock(side_effect=Blocked))
        self.enterContext(patch('platform.system', return_value='FreeBSD'))
        self.tool = self.enterContext(patch('lurker_lab.build.script_test_tools.administrator_file',
                                          return_value=('/usr/local/bin/gpatch', 'a'*64)))

    def test_private_alias_uses_verified_gnu_patch_and_preserves_input_environment(self):
        original = dict(self.inputs.environment)
        result = script_test_environment(self.case, self.inputs)
        alias = self.root / 'source-test-tools/patch'
        self.assertEqual(os.readlink(alias), '/usr/local/bin/gpatch')
        self.assertEqual(result['PATH'], str(alias.parent) + ':/usr/bin:/bin')
        self.assertEqual(self.inputs.environment, original)
        self.case.operation.assert_called_once_with('source-test-gnu-patch', ['/usr/local/bin/gpatch', '--version'],
            self.inputs.source, original | {'PYTHONDONTWRITEBYTECODE': '1'}, timeout_seconds=30)
        self.assertFalse(self.case.add_evidence.call_args.args[1]['host_configuration_changed'])

    def test_script_fixtures_use_the_real_assigned_temporary_directory(self):
        self.case.recipe['host'] = 'ubuntu'
        alias = self.root / 'alias'
        alias.symlink_to(self.root)
        self.inputs.environment['TMPDIR'] = str(alias)
        self.assertEqual(script_test_environment(self.case, self.inputs)['TMPDIR'], str(self.root))
        self.assertEqual(self.inputs.environment['TMPDIR'], str(alias))
        self.case.operation.assert_not_called()

    def test_apple_script_uses_the_native_login_user_gnu_patch_and_rechecks_identity(self):
        self.case.recipe['host'] = 'macos'
        tool = '/opt/homebrew/Cellar/gpatch/2.8/bin/gpatch'
        with (patch('platform.system', return_value='Darwin'),
              patch('lurker_lab.build.script_test_tools.patch_identity', return_value=(tool, 'b'*64)) as checked):
            result = script_test_environment(self.case, self.inputs)
        self.assertEqual(checked.call_count, 2)
        checked.assert_called_with('Darwin', '/opt/homebrew/bin/gpatch')
        self.assertEqual(os.readlink(Path(result['PATH'].split(':')[0]) / 'patch'), tool)
        self.tool.assert_not_called()

    def test_other_hosts_keep_the_declared_environment_without_a_freebsd_probe(self):
        self.case.recipe['host'] = 'debian'
        result = script_test_environment(self.case, self.inputs)
        self.assertEqual(result, self.inputs.environment | {'PYTHONDONTWRITEBYTECODE': '1'})
        self.case.operation.assert_not_called()
        self.tool.assert_not_called()

    def test_missing_or_changed_tool_is_a_setup_block_before_an_alias_is_created(self):
        for effect in (FileNotFoundError('missing'), ValueError('unsafe'),
                       [('/usr/local/bin/gpatch', 'a'*64), ('/usr/local/bin/gpatch', 'b'*64)]):
            self.tool.side_effect = effect
            with self.assertRaises(Blocked): script_test_environment(self.case, self.inputs)
            self.assertFalse((self.root / 'source-test-tools').exists())
        self.assertEqual(self.case.block.call_args.args[0], 'setup')

    def test_bsd_patch_or_incomplete_version_cannot_be_admitted_as_gnu_patch(self):
        self.log.write_bytes(b'patch 2.0-FreeBSD\n')
        with self.assertRaises(Blocked): script_test_environment(self.case, self.inputs)
        self.log.write_bytes(b'GNU patch 2.8\n')
        self.case.operation.return_value['retained'] = True
        with self.assertRaises(Blocked): script_test_environment(self.case, self.inputs)
        self.assertFalse((self.root / 'source-test-tools').exists())

    def test_foreign_alias_directory_is_preserved(self):
        directory = self.root / 'source-test-tools'
        directory.mkdir()
        (directory / 'patch').write_bytes(b'preserve')
        with self.assertRaises(FileExistsError): script_test_environment(self.case, self.inputs)
        self.assertEqual((directory / 'patch').read_bytes(), b'preserve')


@unittest.skipUnless(platform.system() == 'FreeBSD', 'requires native FreeBSD GNU patch')
class NativeGNUAliasControl(unittest.TestCase):
    def test_source_test_child_resolves_the_actual_native_gnu_tool(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            inputs = SimpleNamespace(source=root, environment=os.environ | {'PATH': '/usr/bin:/bin'})
            def operation(label, argv, cwd, environment, **options):
                result = subprocess.run(argv, cwd=cwd, env=environment, capture_output=True, timeout=30)
                log = root / 'native-version.log'
                log.write_bytes(result.stdout + result.stderr)
                return {'status': 'completed', 'exit': result.returncode, 'retained': False, 'log': str(log)}
            case = SimpleNamespace(recipe={'host': 'freebsd'}, work=root, retained=[], operation=operation,
                                   add_evidence=Mock(), block=Mock(side_effect=Blocked))
            environment = script_test_environment(case, inputs)
            result = subprocess.run(['patch', '--version'], env=environment, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(result.stdout.startswith(b'GNU patch '))
