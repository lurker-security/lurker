"""E10 fault controls with explicit inert CLI, format and backend boundaries."""

from dataclasses import replace
import platform
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.file_crypto.file_truncated import file_truncated, truncated_length
from lurker_lab.suites.file_crypto.file_truncated_recipe import DIAGNOSTICS, TRUNCATIONS, file_truncated_recipe
from file_crypto import test_file_output as controls


CRYPTO = r'''
def crypt(data,secret,action):
 import hmac
 prefix=b'EXPLICIT-INERT-E10-'+backend.encode()+b'\x00'
 if action=='encrypt':return prefix+len(data).to_bytes(8,'big')+data[::-1]+hmac.digest(secret,data,'sha256')
 if not data.startswith(prefix) or len(data)<len(prefix)+8+32:raise ValueError('inert damaged header')
 length=int.from_bytes(data[len(prefix):len(prefix)+8],'big');plain=data[len(prefix)+8:-32][::-1]
 if len(plain)!=length or not hmac.compare_digest(hmac.digest(secret,plain,'sha256'),data[-32:]):raise ValueError('inert damaged payload')
 return plain
'''

CLI = r'''
import os,pathlib,shutil,subprocess,sys,tempfile,termios
args=sys.argv[1:];action=args[0];backend=args[args.index('--method')+1];source,destination=map(pathlib.Path,args[-2:])
os.umask(0o077)
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL);termios.tcsetattr(tty,termios.TCSANOW,flags)
tty.write(b'New passphrase: ' if sys.argv[1]=='encrypt' else b'Passphrase: ');secret=tty.readline().rstrip(b'\n');tty.write(b'\n')
if action=='encrypt':
 tty.write(b'Confirm new passphrase: ');confirm=tty.readline().rstrip(b'\n');tty.write(b'\n')
 if confirm!=secret:raise SystemExit(2)
def native():
 if backend=='gnupg':subprocess.run([shutil.which('gpg'),'--batch'],check=True,stdout=subprocess.DEVNULL)
 if backend=='openssl':
  subprocess.run([shutil.which('openssl'),'version'],check=True,stdout=subprocess.DEVNULL)
  subprocess.run([shutil.which('openssl'),'info','-modulesdir'],check=True,stdout=subprocess.DEVNULL)
native()
# EXTRA_NATIVE
print(secret.hex(),flush=True)
# CRYPTO_IMPLEMENTATION
descriptor,stage=tempfile.mkstemp(prefix='.lurker-file-',dir=destination.parent)
try:
 data=crypt(source.read_bytes(),secret,action)
except ValueError:
 os.close(descriptor);os.unlink(stage)
 # FAILED_OUTPUT
 # FAILED_STAGING
 # DAMAGED_SOURCE
 # DAMAGED_BASELINE
 # REFUSAL_SUCCESS
 print(DIAGNOSTICS[backend],file=sys.stderr);raise SystemExit(2)
# WRONG_RESTORED
# SMALL_CIPHER
with os.fdopen(descriptor,'wb') as output:output.write(data)
os.replace(stage,destination)
# WRONG_MODE
# SOURCE_DAMAGE
'''.replace('# CRYPTO_IMPLEMENTATION', CRYPTO).replace('DIAGNOSTICS[backend]', repr({backend: next(iter(value.values())) for backend, value in DIAGNOSTICS.items()}) + '[backend]')


class TruncatedControl(controls.OutputControl):
    def __init__(self, testcase):
        super().__init__(testcase)
        self.binary.write_text('#!' + self.inputs.tools['python'] + '\n' + CLI)
        self.payload.write_bytes(b'Public E10 input fixture.\n' * 100)
        self.expected.update(bytes=self.payload.stat().st_size, sha256=sha256_file(self.payload))

    def execute(self, backend='age', host='debian', identity_system=None):
        def configure(recipe):
            recipe.clear()
            recipe.update(file_truncated_recipe(host, backend))
            recipe['parameters']['input'] = self.expected
        self.case = self.fixture.case('E01', configure, host=host)
        identity = SimpleNamespace(system=identity_system or ('Darwin' if host == 'macos' else platform.system()))
        with patch('lurker_lab.suites.file_crypto.file_truncated.installed_candidate', side_effect=self.installed) as installed, \
             patch('lurker_lab.suites.file_crypto.file_truncated.secrets.token_urlsafe', return_value=controls.PASSWORD) as generated:
            result = self.case.run(lambda case: file_truncated(case, self.inputs, identity, {}, self.payload))
        self.credential_calls, self.installed_calls = generated.call_count, installed.call_count
        self.testcase.assertIn(result['cleanup'], {'clean', 'not-needed'}, result['steps'][-1]['id'] if result['steps'] else 'no-steps')
        for root in (self.case.result_root, self.case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    for secret in (controls.PASSWORD.encode(), controls.PASSWORD.encode().hex().encode()):
                        self.testcase.assertNotIn(secret, path.read_bytes(), str(path))
        return result


class FileTruncatedCaseTests(unittest.TestCase):
    def setUp(self):
        self.control = TruncatedControl(self)

    def failed_at(self, identifier, backend='age'):
        result = self.control.execute(backend)
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', identifier))
        self.assertTrue(any(path.endswith('-backend-invocations.json') for path in result['evidence']))

    def test_embedded_age_needs_no_optional_backend_and_rejects_all_three_vectors(self):
        self.control.inputs = replace(self.control.inputs, tools={'python': self.control.inputs.tools['python']}, native_providers={})
        result = self.control.execute()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'), result['steps'][-1]['id'])

    def test_gnupg_binds_exactly_five_confined_calls(self):
        result = self.control.execute('gnupg')
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])

    def test_cms_binds_exactly_five_version_and_module_query_pairs(self):
        result = self.control.execute('openssl')
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])

    def test_mac_runs_each_backend_and_all_preservation_checks(self):
        for backend in DIAGNOSTICS:
            with self.subTest(backend=backend):
                control = TruncatedControl(self)
                result = control.execute(backend, 'macos')
                self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
                for name in TRUNCATIONS:
                    self.assertIn(name + '-inputs-unchanged', [step['id'] for step in result['steps']])

    def test_mac_cannot_publish_partial_plaintext(self):
        self.control.change('# FAILED_OUTPUT', "destination.write_bytes(b'partial plaintext')")
        result = self.control.execute(host='macos')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'prefix-eight-destination-absent'))

    def test_mac_recipe_and_host_must_agree(self):
        for host, system in (('debian', 'Darwin'), ('macos', 'Linux')):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, 'native platform'):
                TruncatedControl(self).execute(host=host, identity_system=system)

    def test_missing_provider_blocks_only_cms_before_credentials(self):
        self.control.inputs = replace(self.control.inputs, native_providers={})
        result = self.control.execute('openssl')
        self.assertEqual((result['status'], result['reason'], result['steps']), ('BLOCKED', 'setup', []))
        self.assertEqual(self.control.credential_calls, 0)

    def test_missing_gnupg_blocks_its_own_variant_before_credentials(self):
        self.control.inputs = replace(self.control.inputs, tools={'python': self.control.inputs.tools['python']})
        result = self.control.execute('gnupg')
        self.assertEqual((result['status'], result['reason'], result['steps']), ('BLOCKED', 'setup', []))
        self.assertEqual(self.control.credential_calls, 0)

    def test_baseline_must_restore_exactly_before_negative_tests_can_run(self):
        self.control.change('# WRONG_RESTORED', "if action=='decrypt':data=b'incorrect restored bytes'")
        self.failed_at('baseline-restored-byte-match')

    def test_baseline_restoration_must_be_private(self):
        self.control.change('# WRONG_MODE', "if action=='decrypt':destination.chmod(0o644)")
        self.failed_at('baseline-restored-private')

    def test_ciphertext_must_be_private(self):
        self.control.change('# WRONG_MODE', 'destination.chmod(0o644)')
        self.failed_at('cipher-private')

    def test_baseline_ciphertext_must_be_large_enough_for_all_vectors(self):
        self.control.change('# SMALL_CIPHER', "if action=='encrypt':data=b'short'")
        self.failed_at('cipher-nonempty-and-distinct')

    def test_baseline_inputs_must_not_change(self):
        self.control.change('# SOURCE_DAMAGE', "source.write_bytes(b'changed source')")
        self.failed_at('baseline-inputs-unchanged')

    def test_nonzero_decryption_cannot_publish_even_an_empty_output(self):
        self.control.change('# FAILED_OUTPUT', "destination.write_bytes(b'')")
        self.failed_at('prefix-eight-destination-absent')

    def test_nonzero_decryption_cannot_leave_partial_plaintext(self):
        self.control.change('# FAILED_OUTPUT', "destination.write_bytes(b'partial plaintext')")
        self.failed_at('prefix-eight-destination-absent')

    def test_dangling_destination_link_is_not_an_absent_destination(self):
        self.control.change('# FAILED_OUTPUT', "destination.symlink_to('missing-target')")
        self.failed_at('prefix-eight-destination-absent')

    def test_failed_decryption_must_remove_its_private_staging(self):
        self.control.change('# FAILED_STAGING', "(destination.parent/'.lurker-file-leftover').write_bytes(b'partial plaintext')")
        self.failed_at('prefix-eight-staging-absent')

    def test_failed_decryption_must_not_leave_plaintext_under_an_unexpected_name(self):
        self.control.change('# FAILED_STAGING', "(destination.parent/'extra').write_bytes(b'partial plaintext')")
        self.failed_at('prefix-eight-staging-absent')

    def test_damaged_input_digest_and_inode_must_not_change(self):
        self.control.change('# DAMAGED_SOURCE', "source.write_bytes(b'changed damaged input')")
        self.failed_at('prefix-eight-inputs-unchanged')

    def test_full_baseline_ciphertext_remains_immutable_during_rejection(self):
        self.control.change('# DAMAGED_BASELINE', "(source.parent/'encrypted').write_bytes(b'changed original ciphertext')")
        self.failed_at('prefix-eight-inputs-unchanged')

    def test_nonzero_exit_requires_a_predefined_decryption_diagnostic(self):
        content = self.control.binary.read_text()
        for literals in DIAGNOSTICS.values():
            for literal in literals.values():
                content = content.replace(literal, 'unclassified failure')
        self.control.binary.write_text(content)
        self.failed_at('prefix-eight-diagnostic')

    def test_malformed_input_with_exit_zero_cannot_pass(self):
        self.control.change('# REFUSAL_SUCCESS', 'raise SystemExit(0)')
        self.failed_at('prefix-eight-decrypt-exit')

    def test_backend_query_counts_are_not_inferred_from_exit_status(self):
        self.control.change('# EXTRA_NATIVE', 'native()')
        self.failed_at('backend-invocations-bound', 'openssl')

    def test_truncation_formulas_are_bounded_and_reject_undeclared_vectors(self):
        self.assertEqual([truncated_length(name, 100) for name in TRUNCATIONS], [8, 50, 99])
        for name, length in (('unknown', 100), ('half', 64), ('half', 16*1024*1024+1), ('half', True)):
            with self.assertRaises(ValueError):
                truncated_length(name, length)
