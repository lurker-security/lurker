import copy
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_commands import isolation_command


class IsolationCommandControls(unittest.TestCase):
    def setUp(self):
        self.claim = {'lock': {'uid': 1001}, 'specification': {'schema': 3, 'search_path': '/usr/bin:/bin',
            'files': [{'path': '/usr/local/lib/libcrypto.so.3'}, {'path': '/lib/libc.so.6'},
                      {'path': '/lib/libc.so.6'}, {'path': '/usr/lib/lurker/bin/lurker'}, {'path': '/usr/bin/openssl'}]}}
        self.selection = {'entry': '/usr/lib/lurker/bin/lurker', 'missing': 'gnupg',
                          'present_backend': 'openssl', 'present_candidates': ['/usr/bin/openssl']}
        patched = patch('lurker_lab.suites.file_crypto.isolation_commands.validate_isolation_spec', side_effect=lambda *args: copy.deepcopy(self.selection))
        patched.start()
        self.addCleanup(patched.stop)

    def command(self, name):
        return isolation_command(self.claim, name)

    def test_missing_backend_exercises_the_real_cli_after_both_private_prompts(self):
        result = self.command('missing-backend')
        self.assertEqual(result['argv'], ['/usr/lib/lurker/bin/lurker', 'encrypt', '--method', 'gnupg', '--passphrase',
                                         '/work/payload/input.pdf', '/work/payload/missing.out'])
        self.assertEqual(result['prompts'], [b'New passphrase: ', b'Confirm new passphrase: '])
        self.assertEqual(result['diagnostics'], {'dependency': 'GnuPG is unavailable. Install gpg and make it available on PATH.'})
        self.selection.update(missing='openssl', present_backend='gnupg', present_candidates=['/usr/local/bin/gpg2'])
        result = self.command('missing-backend')
        self.assertEqual(result['argv'][3], 'openssl')
        self.assertIn('OpenSSL 3 or newer is required for CMS.', result['diagnostics']['dependency'])

    def test_retained_backend_is_started_at_its_frozen_in_root_path(self):
        result = self.command('backend-version')
        self.assertEqual((result['argv'], result['prompts'], result['diagnostics'], result['seconds']),
                         (['/usr/bin/openssl', 'version'], [], {'backend-version': 'OpenSSL'}, 30))
        self.selection.update(missing='openssl', present_backend='gnupg', present_candidates=['/usr/local/bin/gpg2'])
        result = self.command('backend-version')
        self.assertEqual(result['argv'], ['/usr/local/bin/gpg2', '--version'])
        self.assertEqual(result['diagnostics'], {'backend-version': 'gpg (GnuPG)'})

    def test_embedded_age_uses_fixed_paths_and_no_external_age_dependency(self):
        encrypted = self.command('age-encrypt')
        restored = self.command('age-decrypt')
        self.assertEqual(encrypted['argv'][1:5], ['encrypt', '--method', 'age', '--passphrase'])
        self.assertEqual(restored['argv'][1:5], ['decrypt', '--method', 'age', '--passphrase'])
        self.assertEqual(encrypted['argv'][-1], restored['argv'][-2])
        self.assertEqual(restored['argv'][-1], '/work/payload/restored.pdf')
        self.assertEqual(restored['prompts'], [b'Passphrase: '])
        self.assertEqual(encrypted['diagnostics'], {})
        self.selection.update(missing='openssl', present_backend='gnupg', present_candidates=['/usr/local/bin/gpg2'])
        self.assertEqual(self.command('age-encrypt')['argv'], encrypted['argv'])
        self.assertEqual(self.command('age-decrypt')['argv'], restored['argv'])

    def test_library_search_contains_only_unique_frozen_in_root_elf_directories(self):
        result = self.command('backend-version')
        self.assertEqual(result['environment'], {'HOME': '/work/home', 'TMPDIR': '/work/tmp', 'PATH': '/usr/bin:/bin',
            'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC', 'LD_LIBRARY_PATH': '/lib:/usr/local/lib'})
        self.claim['specification']['files'] = []
        self.assertNotIn('LD_LIBRARY_PATH', self.command('backend-version')['environment'])

    def test_arbitrary_commands_and_old_profiles_refuse_before_dispatch(self):
        for name in ('/bin/sh', 'exec', '../startup', ['age-encrypt'], None):
            with self.assertRaisesRegex(ValueError, 'unknown isolated'):
                self.command(name)
        for schema in (1, 2):
            self.claim['specification']['schema'] = schema
            with self.assertRaisesRegex(ValueError, 'pinned public input'):
                self.command('age-encrypt')
