import copy
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_runtime import freeze_file_root
from lurker_lab.suites.file_crypto.file_discovery import discovery_candidates


class IsolationRuntimeControls(unittest.TestCase):
    def setUp(self):
        self.binary = '/usr/lib/lurker/bin/lurker'
        self.cli = {'path': self.binary, 'source': self.binary, 'sha256': 'a'*64, 'identity': {'uid': 0}}
        self.library = {'path': '/lib/libc.so.6', 'source': '/usr/lib/libc.so.6', 'sha256': 'b'*64, 'identity': {'uid': 0}}
        self.backend = {'path': '/opt/openssl/bin/openssl-3.6', 'source': '/opt/openssl/bin/openssl-3.6',
                        'sha256': 'c'*64, 'identity': {'uid': 1001}}
        self.installed = {'path': self.binary, 'files': {self.binary.lstrip('/'): {'sha256': self.cli['sha256'], 'executable': True}}}
        self.packet = {'public': 'control'}
        patched = patch('lurker_lab.suites.file_crypto.isolation_runtime.runtime_manifest', side_effect=self.manifest)
        self.manifest_call = patched.start()
        self.addCleanup(patched.stop)
        patched = patch('lurker_lab.suites.file_crypto.isolation_runtime.validate_isolation_spec')
        self.validation = patched.start()
        self.addCleanup(patched.stop)

    def manifest(self, executable, system, query):
        entry = self.cli if executable == self.binary else self.backend
        return {'entry': executable, 'files': copy.deepcopy([entry, self.library])}

    def freeze(self, missing='gnupg', system='Linux'):
        return freeze_file_root(self.binary, self.installed, self.backend['path'], system, 1001, missing, self.packet, lambda _: None)

    def test_exact_installed_cli_and_one_retained_tool_share_a_conflict_free_runtime(self):
        specification = self.freeze()
        self.assertEqual(specification['entry'], self.binary)
        self.assertEqual(specification['missing'], 'gnupg')
        self.assertEqual(len(specification['files']), 3)
        self.assertIn('/usr/local/bin/eopenssl', [record['path'] for record in specification['files']])
        self.assertEqual(specification['public_input'], self.packet)
        self.validation.assert_called_once_with(specification, 1001)
        self.assertEqual(self.manifest_call.call_count, 2)

    def test_nonstandard_openssl_names_use_an_actual_fixed_discovery_candidate(self):
        for leaf in ('openssl-3.6', 'eopenssl'):
            self.backend.update(path='/opt/openssl/bin/'+leaf, source='/opt/openssl/bin/'+leaf)
            specification = self.freeze()
            candidates = discovery_candidates('openssl', specification['search_path'])
            copied = next(record for record in specification['files'] if record['source'] == self.backend['source'])
            self.assertEqual(copied['path'], '/usr/local/bin/eopenssl')
            self.assertIn(copied['path'], candidates)

    def test_gnupg_alias_is_explicitly_searchable_without_requiring_missing_openssl(self):
        self.backend.update(path='/usr/local/bin/gpg-custom', source='/usr/local/bin/gpg-custom')
        specification = self.freeze('openssl')
        self.assertIn('/usr/local/bin/gpg', [record['path'] for record in specification['files']])
        self.assertTrue(specification['search_path'].startswith('/usr/local/bin:'))
        self.assertEqual(self.manifest_call.call_args.args[0], self.backend['source'])

    def test_changed_unowned_or_nonexecutable_installed_entry_cannot_be_frozen(self):
        for field, value in (('sha256', '0'*64), ('executable', False)):
            before = copy.deepcopy(self.installed)
            self.installed['files'][self.binary.lstrip('/')][field] = value
            with self.assertRaisesRegex(ValueError, 'admitted installed inventory'):
                self.freeze()
            self.installed = before
        self.cli['identity']['uid'] = 1001
        with self.assertRaisesRegex(ValueError, 'admitted installed inventory'):
            self.freeze()

    def test_conflicting_common_library_records_refuse_instead_of_overwriting(self):
        original = self.manifest
        def changed(executable, system, query):
            result = original(executable, system, query)
            if executable != self.binary:
                result['files'][1]['sha256'] = '0'*64
            return result
        self.manifest_call.side_effect = changed
        with self.assertRaisesRegex(ValueError, 'conflicting runtime objects'):
            self.freeze()

    def test_physical_mac_and_unknown_backend_refuse_before_loader_observation(self):
        for missing, system in (('gnupg', 'Darwin'), ('age', 'Linux')):
            with self.assertRaisesRegex(ValueError, 'assigned native VM'):
                self.freeze(missing, system)
        self.manifest_call.assert_not_called()
