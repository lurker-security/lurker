import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.packages.elf_runtime import observe_elf
from lurker_lab.suites.file_crypto.isolation_spec import validate_isolation_spec
from packages.test_elf_runtime import write_elf


class IsolationSpecControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        source = write_elf(root / 'runtime', interpreter=None)
        self.record = observe_elf(str(source))
        self.specification = {'schema': 1, 'system': 'Linux', 'entry': '/usr/lib/lurker/bin/lurker',
            'missing': 'gnupg', 'search_path': '/usr/bin:/bin',
            'files': [self.record | {'path': '/usr/lib/lurker/bin/lurker'}, self.record | {'path': '/usr/bin/openssl'}]}

    def verify(self, specification=None):
        return validate_isolation_spec(self.specification if specification is None else specification, os.getuid())

    def test_independent_missing_backend_keeps_the_other_backend_explicitly_present(self):
        result = self.verify()
        self.assertEqual((result['missing'], result['present_backend'], result['present_candidates']), ('gnupg', 'openssl', ['/usr/bin/openssl']))
        changed = copy.deepcopy(self.specification)
        changed['missing'] = 'openssl'
        changed['files'][1]['path'] = '/usr/bin/gpg2'
        result = self.verify(changed)
        self.assertEqual(result['present_candidates'], ['/usr/bin/gpg2'])

    def test_hardcoded_candidate_cannot_survive_an_empty_path(self):
        for missing, path in (('gnupg', '/opt/homebrew/bin/gpg2'), ('openssl', '/usr/local/bin/eopenssl')):
            changed = copy.deepcopy(self.specification)
            changed.update(missing=missing, search_path='')
            changed['files'].append(self.record | {'path': path})
            with self.assertRaisesRegex(ValueError, 'missing dependency'):
                self.verify(changed)

    def test_a_new_versioned_executable_cannot_bypass_dependency_isolation(self):
        for path in ('/usr/local/bin/eopenssl42', '/opt/homebrew/opt/openssl@4.2/bin/openssl'):
            changed = copy.deepcopy(self.specification)
            changed.update(missing='openssl', search_path='')
            changed['files'][1]['path'] = '/usr/bin/gpg'
            changed['files'].append(self.record | {'path': path})
            with self.assertRaisesRegex(ValueError, 'missing dependency'):
                self.verify(changed)

    def test_both_optional_backends_cannot_be_omitted_or_silently_collapsed(self):
        changed = copy.deepcopy(self.specification)
        changed['files'].pop()
        with self.assertRaisesRegex(ValueError, 'other optional'):
            self.verify(changed)

    def test_duplicate_paths_parent_conflicts_and_different_abi_are_rejected(self):
        for addition in (self.specification['files'][0], self.record | {'path': '/usr/lib/lurker/bin'},
                         self.record | {'path': '/usr/lib/libfixture.so', 'elf': self.record['elf'] | {'machine': 183}}):
            changed = copy.deepcopy(self.specification)
            changed['files'].append(addition)
            with self.assertRaises(ValueError):
                self.verify(changed)

    def test_missing_interpreter_and_noninstalled_entry_are_rejected(self):
        changed = copy.deepcopy(self.specification)
        changed['files'][0]['elf']['interpreter'] = '/lib/absent-loader'
        with self.assertRaisesRegex(ValueError, 'ELF interpreter'):
            self.verify(changed)
        with self.assertRaisesRegex(ValueError, 'installed CLI layout'):
            self.verify(self.specification | {'entry': '/tmp/unadmitted-lurker'})

    def test_unknown_schema_platform_fields_and_oversized_selection_are_rejected(self):
        for change in ({'schema': True}, {'system': 'Darwin'}, {'extra': 'not permitted'}, {'files': []}, {'files': self.specification['files']*129}):
            with self.assertRaises(ValueError):
                self.verify(self.specification | change)

    def test_second_schema_selects_only_the_fixed_file_io_profile(self):
        self.verify(self.specification | {'schema': 2, 'io_profile': 'file'})
        for change in ({'io_profile': 'file'}, {'schema': 2}, {'schema': 2, 'io_profile': 'host-devices'},
                       {'schema': 2, 'io_profile': 'file', 'device': '/dev/sda'}):
            with self.assertRaises(ValueError):
                self.verify(self.specification | change)

    def test_third_schema_requires_a_verified_public_input_and_file_io_profile(self):
        selected = self.specification | {'schema': 3, 'io_profile': 'file', 'public_input': {'control': 'public'}}
        with patch('lurker_lab.suites.file_crypto.isolation_spec.public_input_bytes', return_value=b'public') as decoder:
            self.verify(selected)
            decoder.assert_called_once_with(selected['public_input'])
        for value in (selected, selected | {'io_profile': 'arbitrary'},
                      {key: value for key, value in selected.items() if key != 'public_input'},
                      selected | {'schema': 2}):
            with self.assertRaises(ValueError):
                self.verify(value)
