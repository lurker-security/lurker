"""Check FreeBSD B03 input identity without native libraries or downloads."""

from datetime import timedelta
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_build.common.records import atomic_json, sha256_file
from lurker_build.common.commands import execute, utc_now, utc_text
from lurker_build.engine.freebsd_script_inputs import CRYPTOMATOR_ARCHIVES, DOWNLOAD_ARCHIVES, freebsd_script_inputs, guardian_inputs


class Blocked(Exception):
    pass


class FreeBSDSourceInputControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.protected = self.root / 'installed'
        self.protected.mkdir()
        self.source = self.root / 'source'
        self.guardian_files = {
            'tools/lkl/lklfuse.c': b'fixed native client',
            'tools/lkl/include/lkl.h': b'fixed interface',
            'tools/lkl/include/lkl_host.h': b'fixed host interface',
            'tools/lkl/include/lkl_autoconf.h': b'#define LKL_HOST_CONFIG_BSD y\n' * 2,
            'tools/lkl/include/lkl/linux/types.h': b'generated native header',
        }
        for name, content in self.guardian_files.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.digests = {name: hashlib.sha256(content).hexdigest() for name, content in self.guardian_files.items()}
        self.installation = {'manifest': str(self.protected / '.installation.json'),
                             'path': '/usr/local/sbin/lklfuse-host-guardian', 'sha256': 'a'*64}
        manifest = self.protected / 'host-tool.json'
        atomic_json(manifest, {'guardian_protocol': 'freebsd-lkl-guardian-5',
                              'build_command': [str(self.source / 'tools/lkl/lklfuse')]})
        atomic_json(self.protected / 'kernel-inputs.json', {
            'base_manifest_sha256': sha256_file(manifest), 'base_binary_sha256': self.installation['sha256'],
            'source_files': {name: {'sha256': checksum} for name, checksum in self.digests.items()
                             if 'include/lkl/' not in name and not name.endswith('/lkl_autoconf.h')},
            'compiled_files': {'headers/linux/types.h': self.digests['tools/lkl/include/lkl/linux/types.h']},
            'host_configuration': '  export LKL_HOST_CONFIG_BSD=y\n',
        })

    def test_guardian_source_and_generated_headers_are_copied_from_audited_bytes(self):
        destination = self.root / 'test-inputs'
        self.assertEqual(guardian_inputs(self.installation, destination), self.digests)
        for name, content in self.guardian_files.items():
            self.assertEqual((destination / name).read_bytes(), content)
        (self.source / 'tools/lkl/include/lkl/linux/types.h').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'audited native build'):
            guardian_inputs(self.installation, self.root / 'changed')

    def test_generated_host_header_must_match_the_audited_native_configuration(self):
        (self.source / 'tools/lkl/include/lkl_autoconf.h').write_bytes(b'#define LKL_HOST_CONFIG_BSD n\n')
        with self.assertRaisesRegex(ValueError, 'audited configuration'):
            guardian_inputs(self.installation, self.root / 'foreign-header')

    def test_missing_guardian_input_blocks_before_download_or_source_tests(self):
        case = SimpleNamespace(work=self.root, block=Mock(side_effect=Blocked), operation=Mock())
        with patch('lurker_build.engine.freebsd_script_inputs.observe_installation', return_value=None):
            with self.assertRaises(Blocked):
                freebsd_script_inputs(case, None, {})
        self.assertEqual(case.block.call_args.args[1]['capability'], 'freebsd-guardian-source-tests')
        case.operation.assert_not_called()

    def test_archive_preparation_executes_only_the_requested_product_verifier_inputs(self):
        builder, lock, cache = self.root / 'builder.py', self.root / 'pin.json', self.root / 'cache'
        builder.write_text("def verified_download(record, cache, offline):\n"
                           "    assert not offline\n"
                           "    (cache / record['name']).write_text('verifier invoked')\n")
        atomic_json(lock, {'archives': {name: {'name': name} for name in (*CRYPTOMATOR_ARCHIVES, 'unrequested')}})
        subprocess.run([sys.executable, '-B', '-c', DOWNLOAD_ARCHIVES, str(builder), str(lock), str(cache),
                        *CRYPTOMATOR_ARCHIVES], check=True, timeout=10)
        self.assertEqual({item.name for item in cache.iterdir()}, set(CRYPTOMATOR_ARCHIVES))

    def test_pinned_archives_and_native_profile_reach_child_only_after_verification(self):
        case = SimpleNamespace(work=self.root / 'case', retained=[], block=Mock(side_effect=Blocked),
                               add_evidence=Mock())
        port = self.source / 'lurker/native/folder/cryptomator/freebsd'
        archives = {name: {'url': 'https://example.invalid/' + name,
                          'sha256': hashlib.sha256(name.encode()).hexdigest()} for name in CRYPTOMATOR_ARCHIVES}
        atomic_json(port / 'sources.json', {'archives': archives})
        inputs = SimpleNamespace(source=self.source, tools={'python': '/native/python', 'cc': '/native/cc'})

        def operation(label, argv, cwd, environment, **kwargs):
            self.assertEqual(cwd, self.source)
            if label == 'freebsd-cryptomator-source-archives':
                self.assertEqual(tuple(argv[-3:]), CRYPTOMATOR_ARCHIVES)
                cache = Path(argv[-4])
                cache.mkdir()
                for name in archives:
                    (cache / name).write_bytes(name.encode())
            else:
                self.assertEqual(label, 'freebsd-cryptomator-native-abi')
                self.assertEqual(argv[2], str(port / 'probe.py'))
                profile = Path(argv[-1]) / 'abi-profile.json'
                atomic_json(profile, {'native': 'fixture'})
                atomic_json(profile.parent / 'probe-result.json', {'status': 'passed-native-header-probe',
                                                                   'abi_profile_sha256': sha256_file(profile)})
            return {'status': 'completed', 'exit': 0}

        case.operation = Mock(side_effect=operation)
        with patch('lurker_build.engine.freebsd_script_inputs.observe_installation', return_value=self.installation):
            result = freebsd_script_inputs(case, inputs, {'PATH': '/native'})
        self.assertEqual(result['PATH'], '/native')
        self.assertEqual(result['LURKER_FREEBSD_LKL_BINARY'], self.installation['path'])
        self.assertEqual(Path(result['LURKER_FREEBSD_LKL_CLIENT_SOURCE']).read_bytes(), b'fixed native client')
        self.assertEqual(sha256_file(Path(result['LURKER_FREEBSD_CRYPTO_SOURCE_CACHE']) / 'jfuse-api'),
                         archives['jfuse-api']['sha256'])
        self.assertTrue(Path(result['LURKER_FREEBSD_ABI_PROFILE']).is_file())
        case.block.assert_not_called()

        argv = [sys.executable, '-c', 'import json, os; print(json.dumps(dict(os.environ)))']
        deadline = utc_text(utc_now() + timedelta(minutes=1))
        with self.assertRaisesRegex(ValueError, 'unapproved variable LURKER_FREEBSD_'):
            execute(argv, self.source, result, self.root / 'qa', 10, deadline)
        child = execute(argv, self.source, result, self.root / 'unittest-exit', 10, deadline, build=True)
        self.assertEqual(child['exit'], 0)
        child_environment = json.loads(Path(child['log']).read_text())
        for name, value in result.items():
            self.assertEqual(child_environment.get(name), value)
