from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.openbsd.openbsd_state import installed_state
from openbsd import test_openbsd_database as fixtures


class OpenbsdInstalledStateControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.OpenbsdDatabaseControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root/'pkgdb'
        self.database.mkdir()
        self.candidate = {'version': '0.1.0', 'files': self.fixture.audited['files'], 'native': {'database': '/var/db/pkg'}}
        self.observed = {'missing': sorted(self.candidate['files']), 'expected_files': len(self.candidate['files']),
                         'bytes_match': False, 'admin_owned': True}
        self.registered = {'exit': 1, 'stdout': '', 'stderr': ''}
        directories = {str(parent) for name in self.candidate['files'] for parent in Path(name).parents if str(parent) != '.'}
        self.audited = self.fixture.audited | {'directories': sorted(directories)}

    def query(self, argv):
        if '-L' in argv:
            return {'exit': 0, 'stdout': ''.join('/'+value+'\n' for value in self.candidate['files'])+'\n', 'stderr': ''}
        return self.registered

    def root_path(self, value, directory=False, single=False):
        path = Path(value)
        if str(value) == '/var/db/pkg':
            return self.database
        if str(value).startswith('/usr/local/'):
            path = self.root/'image'/str(value).removeprefix('/')
        return path

    def state(self):
        with patch('lurker_lab.suites.openbsd.openbsd_state.root_path', side_effect=self.root_path), \
                patch('lurker_lab.suites.openbsd.openbsd_state.observe_files', return_value=self.observed):
            return installed_state(self.candidate, self.audited, self.query, self.fixture.transaction)

    def install_fixture(self):
        self.registered = {'exit': 0, 'stdout': '', 'stderr': ''}
        self.observed = self.observed | {'missing': [], 'bytes_match': True}
        root = self.database/'lurker-0.1.0'
        root.mkdir()
        for name, data in self.fixture.controls.items():
            path = root/name
            path.write_bytes(data)
            path.chmod(0o444 if name == '+DESC' else 0o644)
        for name in self.audited['directories']:
            path = self.root_path('/'+name)
            if path.is_relative_to(self.root):
                path.mkdir(mode=0o755, parents=True, exist_ok=True)
                path.chmod(0o755)
        return root

    def test_absence_requires_no_native_registration_payload_or_private_root(self):
        with patch('os.path.lexists', return_value=False):
            self.assertTrue(self.state()['absent'])
        with patch('os.path.lexists', side_effect=lambda value: value == '/usr/local/libexec/lurker'), self.assertRaises(ValueError):
            self.state()

    def test_partial_registration_and_an_alternate_database_cannot_claim_absence(self):
        (self.database/'partial-lurker-0.1.0').mkdir()
        with patch('os.path.lexists', return_value=False), self.assertRaises(ValueError):
            self.state()
        self.candidate['native']['database'] = '/tmp/unbound-package-database'
        with self.assertRaisesRegex(ValueError, 'fixed native package database'):
            self.state()

    def test_exact_installed_registration_is_bound_to_controls_native_listing_and_directory_inodes(self):
        self.install_fixture()
        value = self.state()
        self.assertTrue(value['installed'])
        self.assertFalse(value['absent'])
        self.assertTrue(value['registration']['audit']['valid'])
        self.assertEqual(set(value['registration']['controls']), set(self.fixture.controls))
        self.assertIn('usr/local/share/lurker', value['directories'])

    def test_extra_native_control_or_changed_payload_prevents_removal_credit(self):
        root = self.install_fixture()
        (root/'+DEINSTALL').write_bytes(b'unplanned script')
        with self.assertRaises(ValueError):
            self.state()
        (root/'+DEINSTALL').unlink()
        self.observed['bytes_match'] = False
        with self.assertRaises(ValueError):
            self.state()

    def test_other_native_identity_or_an_extra_registration_cannot_borrow_the_candidate(self):
        self.install_fixture()
        for value in ('other-0.1.0\n', 'lurker-0.2.0\n', 'lurker-0.1.0\nlurker-0.2.0\n'):
            self.registered['stdout'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.state()
        self.registered['stdout'] = ''
        (self.database/'lurker-0.2.0').mkdir()
        with self.assertRaises(ValueError):
            self.state()

    def test_changed_control_bytes_or_unapproved_native_file_listing_are_rejected(self):
        root = self.install_fixture()
        path = root/'+DESC'
        path.chmod(0o644)
        path.write_bytes(b'changed independent control')
        path.chmod(0o444)
        with self.assertRaises(ValueError):
            self.state()

        path.chmod(0o644)
        path.write_bytes(self.fixture.controls['+DESC'])
        path.chmod(0o444)
        original = self.query
        with patch.object(self, 'query', side_effect=lambda argv: {'exit': 0, 'stdout': '/etc/passwd\n', 'stderr': ''}
                          if '-L' in argv else original(argv)), self.assertRaises(ValueError):
            self.state()

    def test_extra_blank_categories_cannot_hide_an_incomplete_native_listing(self):
        self.install_fixture()
        original = self.query
        def extra_separator(argv):
            result = original(argv)
            if '-L' in argv:
                result['stdout'] += '\n'
            return result
        with patch.object(self, 'query', side_effect=extra_separator), self.assertRaises(ValueError):
            self.state()
