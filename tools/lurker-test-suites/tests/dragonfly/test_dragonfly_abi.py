import hashlib
import json
from datetime import timedelta
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import historical_tools  # noqa: F401
from lurker_build.engine import dragonfly_abi as abi
from lurker_lab.common.assertions import validate_expected
from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.common.commands import execute, utc_now, utc_text
from lurker_lab.suites.schema import case_key


class DragonFlyABITests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.case = Mock(work=self.root / 'work')
        self.case.work.mkdir(mode=0o700)
        self.case.block.side_effect = CaseBlocked('setup')

    def test_recipe_requires_every_exact_named_test(self):
        source = Path(__file__).resolve().parents[4] / 'lurker/native/folder/gocryptfs/dragonfly/adapter_test.go'
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', source.read_text(), re.M)
        recipe = abi.dragonfly_abi_recipe('a' * 64)
        self.assertEqual(case_key(recipe['key'])[:2], ['dragonflybsd', 'Y03'])
        self.assertEqual(recipe['requires'], [])
        checks = {item['id']: item['expected'] for item in recipe['assertions']}
        for item in recipe['assertions']:
            validate_expected(item['comparison'], item['expected'])
        self.assertEqual(checks['native-tests'], [{'name': name, 'outcome': 'pass', 'exit': 0} for name in names])

    def test_missing_source_stops_before_creating_a_component_cache(self):
        with self.assertRaises(CaseBlocked):
            abi.component_cache(self.case, self.root)
        self.assertFalse((self.case.work / 'abi-cache').exists())
        reason, evidence = self.case.block.call_args.args
        self.assertEqual(reason, 'setup')
        self.assertEqual(evidence['capability'], 'dragonfly-go-abi-inputs')
        self.assertIsNone(evidence['pinned'][str(self.root / 'go-inputs' / abi.ENGINE_ARCHIVE)]['sha256'])

    def test_case_uses_provided_inputs_with_a_private_compiler_cache(self):
        provided = self.root / 'go-inputs'
        archive = provided / abi.ENGINE_ARCHIVE
        module = provided / 'go-native-cache/mod' / abi.MODULE_ARCHIVE
        wire = provided / 'base-source/sys/vfs/fuse/fuse_abi.h'
        for path in (archive, module, module.with_suffix('.ziphash'), wire):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'cache fixture')
        pins = ('6969e36aad99027ba87a1113eb9aff995af7457eb99b59f84ebd93ff42f84175',
                '36c636fdcff1b570b10cfd68cdd02e32be67614688e0a9560508fc582c55c049',
                '0f74fd0c9e3b84c454029777b75cf7b5aac207bef5d10dff2a5af16043fb9936')
        with patch.object(abi, 'WIRE_HEADER', self.root / 'no-system-header'), \
             patch.object(abi, 'sha256_file', side_effect=pins), \
             patch.object(abi.shutil, 'disk_usage', return_value=SimpleNamespace(free=2 * 1024**3)):
            cache, base = abi.component_cache(self.case, self.root)
        self.assertEqual(cache.parent, self.case.work)
        self.assertEqual((base / abi.ENGINE_ARCHIVE).resolve(), archive)
        self.assertEqual((base / 'go-native-cache/mod' / abi.MODULE_ARCHIVE).resolve(), module)
        self.assertEqual((base / 'base-source/sys/vfs/fuse/fuse_abi.h').resolve(), wire)
        compiler = base / 'go-native-cache/build'
        self.assertFalse(compiler.is_symlink())
        self.assertEqual(list(compiler.iterdir()), [])
        self.assertFalse((provided / 'go-native-cache/build').exists())

    def test_native_test_log_must_match_its_bounded_command_digest(self):
        log = self.case.work / 'command-18.log'
        data = b'{"Test":"TestNativeStatfsPageUnits","Action":"pass"}\n'
        log.write_bytes(data)
        command = {'argv': ['/usr/local/go126/bin/go', 'test'], 'log': log.name,
                   'log_sha256': hashlib.sha256(data).hexdigest()}
        self.assertIs(abi.native_test_log(self.case, {'commands': [command]}, self.case.work), self.case.add_log.return_value)
        self.case.add_log.assert_called_once_with('native-go-tests', data)
        log.write_bytes(b'replaced')
        self.assertIsNone(abi.native_test_log(self.case, {'commands': [command]}, self.case.work))

    def test_component_bridge_uses_argv_with_a_normal_command_environment(self):
        script = self.root / 'component.py'
        script.write_text("import json, os, sys\nprint(json.dumps([sys.argv, *[os.environ[name] for name in "
                          "('LURKER_NATIVE_CACHE_DIR', 'LURKER_TEST_JOB_DIR', 'LURKER_TEST_SOURCE_COMMIT')]]))\n")
        values = [str(self.root / 'cache path'), str(self.case.work), 'a' * 40]
        argv = [sys.executable, '-I', '-B', '-c', abi.RUN_BUILD_COMPONENT, str(script), *values]
        run = execute(argv, self.root, {'HOME': str(self.root), 'PATH': '/usr/bin:/bin'}, self.root / 'invocation',
                      5, utc_text(utc_now() + timedelta(seconds=10)))
        self.assertEqual(run['exit'], 0)
        self.assertEqual(json.loads(Path(run['log']).read_text()), [[str(script)], *values])


if __name__ == '__main__':
    unittest.main()
