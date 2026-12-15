from io import BytesIO
from pathlib import Path
import platform
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.common.recipes.openbsd_inputs import dependency_paths, native_toolchain, observe_inputs, relink_input, stock_relink_archive
from lurker_lab.suites.openbsd.openbsd_context import verify_context
from lurker_lab.common.checks.native_probe import native_query
import test_workspace as fixtures


class OpenbsdInputBoundaryControls(unittest.TestCase):
    def test_wrong_host_and_stage_fail_before_any_native_query(self):
        with self.assertRaises(ValueError):
            dependency_paths({'os': 'other'})
        with self.assertRaises(ValueError):
            observe_inputs(None, None, SimpleNamespace(system='Linux', host_id='openbsd'), {'os': 'OpenBSD'})
        with patch('platform.system', return_value='NetBSD'), self.assertRaises(ValueError):
            native_toolchain()

    def test_relink_input_requires_a_stock_archive_and_native_shared_object(self):
        original = '/usr/lib/libc.so.104.0'
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'libc.a'
            archive.write_bytes(b'!<arch>\nfixture')
            image = MagicMock(spec=Path)
            image.__str__.return_value = original
            header = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x03\x00\x3e\x00'
            image.open.return_value = BytesIO(header)
            with patch('lurker_lab.common.recipes.openbsd_inputs.stock_relink_archive', side_effect=lambda name: (archive, archive.stat())) as protected:
                self.assertIsNone(relink_input('/usr/local/lib/libc.so.104.0', image, 'amd64'))
                self.assertIsNone(relink_input('/usr/lib/libm.so.10.1', Path('/usr/lib/libm.so.10.1'), 'amd64'))
                protected.assert_not_called()
                self.assertEqual(relink_input(original, image, 'amd64')['path'], str(archive))
                protected.assert_called_once_with(original)
                image.open.return_value = BytesIO(header)
                with self.assertRaisesRegex(ValueError, 'ELF type or architecture'):
                    relink_input(original, image, 'arm64')
                archive.write_bytes(b'not an object archive')
                with self.assertRaisesRegex(ValueError, 'not an object archive'):
                    relink_input(original, image, 'amd64')

    def test_only_the_stock_build_directory_may_use_the_build_account(self):
        original = '/usr/libexec/ld.so'
        root = Path('/usr/share/relink')
        build = SimpleNamespace(st_uid=21, st_gid=0, st_mode=stat.S_IFDIR | 0o770)
        libexec = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o755)
        archive = SimpleNamespace(st_uid=0, st_gid=2, st_mode=stat.S_IFREG | 0o444, st_nlink=1)
        for layout in ((build, libexec, archive), (build, build, archive), (libexec, libexec, build)):
            with (self.subTest(layout=layout), patch('pwd.getpwnam', return_value=SimpleNamespace(pw_uid=21)),
                  patch('lurker_lab.common.recipes.openbsd_inputs.root_path', return_value=root),
                  patch.object(Path, 'lstat', side_effect=layout)):
                if layout == (build, libexec, archive):
                    self.assertEqual(stock_relink_archive(original), (root / 'usr/libexec/ld.so.a', archive))
                else:
                    with self.assertRaisesRegex(ValueError, 'owner, mode or link'):
                        stock_relink_archive(original)


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD package ownership and protected OS Perl are required')
class NativeOpenbsdInputControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.identity = SimpleNamespace(system='OpenBSD', host_id='openbsd', release=platform.release(), arch=platform.machine())
        self.manifest = {'os': 'OpenBSD', 'native_dependencies': [], 'host_tools': {'sudo': '/usr/local/bin/sudo'}}

    def test_native_package_and_base_library_inputs_include_the_complete_perl_toolchain(self):
        def configure(recipe):
            recipe['assertions'] = [item for item in recipe['assertions'] if item['id'] == 'native-package-valid']
        case = self.fixture.case('B05', configure, host='openbsd')
        observed = {}
        def run(current):
            observed.update(observe_inputs(current, self.fixture.inputs, self.identity, self.manifest))
            current.check('native-package-valid', True)
        result = case.run(run)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(observed['database'], '/var/db/pkg')
        self.assertTrue(any(name.startswith('security/sudo') for name in observed['dependencies']))
        self.assertRegex(observed['paths']['/usr/local/bin/sudo']['sha256'], '^[a-f0-9]{64}$')
        self.assertIn('/usr/libdata/perl5/OpenBSD/PkgAdd.pm', observed['toolchain']['files'])
        self.assertIn('/usr/bin/perl', observed['toolchain']['files'])
        self.assertTrue(any(value.startswith('xkbcommon.') for value in observed['wantlibs']))
        journal = case.work/'context-verification'
        journal.mkdir()
        counter = 0
        def query(argv):
            nonlocal counter
            counter += 1
            value = native_query(journal, 'query-'+str(counter), argv, timeout=30, limit=1024**2)
            return {'exit': value['exit'], 'stdout': Path(value['stdout']['path']).read_text(),
                    'stderr': Path(value['stderr']['path']).read_text()}
        self.assertTrue(verify_context(observed, query)['valid'])

    def test_external_dependency_bytes_must_match_the_verified_stage(self):
        manifest = self.manifest | {'native_dependencies': [{'dependencies': [{'bundled': False, 'path': '/usr/local/bin/python3.14',
                                                                              'sha256': '0'*64, 'name': 'python3.14'}]}]}
        with self.assertRaises(ValueError):
            dependency_paths(manifest)

    def test_user_controlled_module_search_roots_cannot_be_observed_as_native_tools(self):
        with patch('lurker_lab.common.recipes.openbsd_inputs.PERL_ROOTS', (str(self.fixture.root),)), self.assertRaises(ValueError):
            native_toolchain()
