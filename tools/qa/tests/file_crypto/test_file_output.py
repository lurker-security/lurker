"""E09 native filesystem controls with an explicitly inert installed CLI."""

from dataclasses import replace
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.file_crypto.file_output import file_output
from lurker_lab.suites.file_crypto.file_output_recipe import EXISTS, REFUSALS, SAME_INPUT, file_output_recipe
import test_workspace as fixtures


PASSWORD = 'Private-E09-passphrase-control-72910463'
CLI = r'''
import os,pathlib,shutil,subprocess,sys,tempfile,termios
args=sys.argv[1:];action=args[0];backend=args[args.index('--method')+1];source,destination=map(pathlib.Path,args[-2:])
os.umask(0o077)
if action in ('generateKeyPair', 'recipientExport'):
 destination.write_bytes(b'inert-' + action.encode())
 raise SystemExit(0)
def native():
 if backend=='gnupg':subprocess.run([shutil.which('gpg'),'--batch'],check=True,stdout=subprocess.DEVNULL)
 if backend=='openssl':
  subprocess.run([shutil.which('openssl'),'version'],check=True,stdout=subprocess.DEVNULL)
  subprocess.run([shutil.which('openssl'),'info','-modulesdir'],check=True,stdout=subprocess.DEVNULL)
reason=None
if os.path.lexists(destination):
 if destination.exists() and os.path.samefile(source,destination):reason=SAME_INPUT
 elif destination.is_symlink() or not destination.is_file() or '--force' not in args:reason=EXISTS
if reason:
 # REFUSAL_DAMAGE
 # REFUSAL_REPLACE
 # REFUSAL_DIRECTORY
 # REFUSAL_LINK
 # REFUSAL_STAGING
 # REFUSAL_NATIVE
 # REFUSAL_SUCCESS
 print(reason,file=sys.stderr);raise SystemExit(2)
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL);termios.tcsetattr(tty,termios.TCSANOW,flags)
tty.write(b'New passphrase: ' if sys.argv[1]=='encrypt' else b'Passphrase: ');secret=tty.readline().rstrip(b'\n');tty.write(b'\n')
if action=='encrypt':
 tty.write(b'Confirm new passphrase: ');confirm=tty.readline().rstrip(b'\n');tty.write(b'\n')
 if confirm!=secret:raise SystemExit(2)
native()
# EXTRA_NATIVE
print(secret.hex(),flush=True)
prefix=b'EXPLICIT-INERT-CRYPTO-'+backend.encode()+b'\x00'
data=prefix+source.read_bytes()[::-1] if action=='encrypt' else source.read_bytes()[len(prefix):][::-1]
# WRONG_RESTORED
# ORIGINAL_DAMAGE
descriptor,stage=tempfile.mkstemp(prefix='.lurker-file-',dir=destination.parent)
with os.fdopen(descriptor,'wb') as output:output.write(data)
os.replace(stage,destination)
# WRONG_MODE
# SOURCE_DAMAGE
# FORCE_STAGING
'''.replace('SAME_INPUT', repr(SAME_INPUT)).replace('EXISTS', repr(EXISTS))


class OutputControl:
    def __init__(self, testcase):
        self.testcase = testcase
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        testcase.addCleanup(self.fixture.doCleanups)
        archive = self.fixture.root / 'tools.zip'
        packaged = package_tools(archive)
        self.gpg = self.fixture.executable('native-gpg', 'raise SystemExit(0)')
        self.openssl = self.fixture.executable('native-openssl', 'print("OpenSSL 3.5.4 inert fixture")')
        library = self.fixture.root / 'libcrypto-inert'
        library.write_bytes(b'explicit inert native library fixture')
        self.provider = {'executable': str(self.openssl), 'library': {'path': str(library), 'sha256': sha256_file(library), 'version': '3.5.4'}}
        self.inputs = replace(self.fixture.inputs, tools={'python': sys.executable, 'gpg': str(self.gpg), 'openssl': str(self.openssl)},
                              tools_archive=archive, tools_sha256=packaged['sha256'], native_providers={'file.cms-shared': self.provider})
        self.binary = self.fixture.executable('lurker-inert', CLI)
        self.payload = self.fixture.root / 'public.pdf'
        self.payload.write_bytes(b'Public E09 input fixture.\n' * 100)
        self.expected = {'name': 'public.pdf', 'url': 'https://invalid.example/public.pdf', 'bytes': self.payload.stat().st_size,
                         'sha256': sha256_file(self.payload)}

    def installed(self, case, state):
        case.artifact_sha256 = '3' * 64
        case.add_evidence('installed-protocol-fixture', {'kind': 'inert-tool-control'})
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def change(self, marker, code):
        content = self.binary.read_text()
        self.testcase.assertIn(marker, content)
        self.binary.write_text(content.replace(marker, code))

    def execute(self, backend='age', host='debian'):
        def configure(recipe):
            recipe.clear()
            recipe.update(file_output_recipe(host, backend))
            recipe['parameters']['input'] = self.expected
        self.case = self.fixture.case('E01', configure, host=host)
        identity = SimpleNamespace(host_id=host, system='Darwin' if host == 'macos' else 'Linux')
        with patch('lurker_lab.suites.file_crypto.file_output.installed_candidate', side_effect=self.installed), \
             patch('lurker_lab.suites.file_crypto.file_output.secrets.token_urlsafe', return_value=PASSWORD) as generated:
            result = self.case.run(lambda case: file_output(case, self.inputs, identity, {}, self.payload))
        self.credential_calls = generated.call_count
        self.testcase.assertIn(result['cleanup'], {'clean', 'not-needed'}, result['steps'][-1]['id'] if result['steps'] else 'no-steps')
        for root in (self.case.result_root, self.case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    for secret in (PASSWORD.encode(), PASSWORD.encode().hex().encode()):
                        self.testcase.assertNotIn(secret, path.read_bytes(), str(path))
        return result


class FileOutputCaseTests(unittest.TestCase):
    def setUp(self):
        self.control = OutputControl(self)

    def require_pass(self, backend, host='debian'):
        result = self.control.execute(backend, host)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'), result['steps'][-1]['id'])

    def test_age_output_semantics_need_no_external_crypto_tool(self):
        self.control.inputs = replace(self.control.inputs, tools={'python': sys.executable}, native_providers={})
        self.require_pass('age')

    def test_gnupg_output_semantics_use_only_two_confined_backend_calls(self):
        self.require_pass('gnupg')

    def test_cms_output_semantics_bind_exactly_two_query_pairs(self):
        self.require_pass('openssl')

    def test_mac_checks_forced_replacement_then_every_refusal_on_each_backend(self):
        for backend in ('age', 'gnupg', 'openssl'):
            with self.subTest(backend=backend):
                control = OutputControl(self)
                result = control.execute(backend, 'macos')
                self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])
                steps = [item['id'] for item in result['steps']]
                self.assertEqual([name for name in steps if '-refuse-' in name and name.endswith('-objects-unchanged')],
                                 [f'{action}-refuse-{kind}-objects-unchanged'
                                  for action in ('encrypt', 'decrypt') for kind in REFUSALS])
                self.assertLess(steps.index('decrypt-force-original-inode-preserved'),
                                steps.index('encrypt-refuse-existing-fixtures-ready'))
                self.assertEqual(result['cleanup'], 'clean')

    def test_mac_detects_a_backend_invocation_during_decryption_refusal(self):
        self.control.change('# REFUSAL_NATIVE', "if action=='decrypt':native()")
        result = self.control.execute('openssl', 'macos')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'decrypt-refuse-existing-backend-unused'))

    def test_mac_refuses_an_incomplete_rejection_list_before_installation(self):
        recipe = file_output_recipe('macos', 'age')
        recipe['parameters']['refusals'].pop()
        case = SimpleNamespace(recipe=recipe)
        identity = SimpleNamespace(host_id='macos', system='Darwin')
        with patch('lurker_lab.suites.file_crypto.file_output.installed_candidate') as admission:
            with self.assertRaisesRegex(ValueError, 'output refusal selection'):
                file_output(case, self.control.inputs, identity, {}, self.control.payload)
        admission.assert_not_called()

    def test_nonzero_refusal_must_preserve_original_bytes(self):
        self.control.change('# REFUSAL_DAMAGE', "source.write_bytes(b'damaged input')")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-existing-objects-unchanged'))

    def test_refusal_must_preserve_inode_even_when_replacement_bytes_match(self):
        self.control.change('# REFUSAL_REPLACE',
                            "stage=destination.with_name('replacement');stage.write_bytes(destination.read_bytes());stage.chmod(0o600);os.replace(stage,destination)")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-existing-objects-unchanged'))

    def test_rejection_must_leave_no_private_staging(self):
        self.control.change('# REFUSAL_STAGING', "(destination.parent/'.lurker-file-leftover').write_bytes(b'partial')")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-existing-staging-absent'))

    def test_refusal_cannot_invoke_optional_backend_even_if_files_are_preserved(self):
        self.control.change('# REFUSAL_NATIVE', 'native()')
        result = self.control.execute('gnupg')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-existing-backend-unused'))

    def test_early_prompt_fails_after_both_force_checks_without_a_waiting_child(self):
        self.control.change('# REFUSAL_SUCCESS', """if '--passphrase' in args:
  try:
   with open('/dev/tty', 'rb') as tty:raise SystemExit(6)
  except OSError:
   print('Cannot read passphrase from terminal',file=sys.stderr)
   raise SystemExit(1)""")
        result = self.control.execute(host='gentoo')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'refuse-before-prompt'))
        flags = {'prompt': True, 'refusal': False, 'signal': False}
        self.assertEqual(result['steps'][-1]['observed'], {'encrypt': flags, 'decrypt': flags})
        exits = [step['observed'] for step in result['steps'] if step['id'].endswith('-prompt-order-exit')]
        self.assertEqual(exits, [1, 1])
        self.assertIn('decrypt-refuse-fifo-staging-absent', [step['id'] for step in result['steps']])
        self.assertIn('decrypt-force-bytes-match', [step['id'] for step in result['steps']])
        self.assertFalse(self.control.case.retained)

    def test_refusal_requires_frozen_diagnostic(self):
        self.control.change('print(reason,file=sys.stderr)', "print('unclassified error',file=sys.stderr)")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-existing-diagnostic'))

    def test_refusal_diagnostic_cannot_hide_a_signal_exit(self):
        self.control.change('# REFUSAL_SUCCESS', """import signal
 print(reason, file=sys.stderr, flush=True)
 signal.raise_signal(signal.SIGTERM)""")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-existing-diagnostic'))
        self.assertFalse(self.control.case.retained)

    def test_refusal_requires_nonzero_exit(self):
        self.control.change('# REFUSAL_SUCCESS', "print(reason,file=sys.stderr);raise SystemExit(0)")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-existing-exit'))

    def test_directory_child_bytes_are_checked_after_rejection(self):
        self.control.change('# REFUSAL_DIRECTORY', "if destination.is_dir():(destination/'child').write_bytes(b'changed child')")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-directory-objects-unchanged'))

    def test_symlink_target_is_checked_independently(self):
        self.control.change('# REFUSAL_LINK',
                            "if destination.is_symlink() and destination.readlink().name=='other':destination.write_bytes(b'changed target')")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-refuse-symlink-other-objects-unchanged'))

    def test_force_cannot_overwrite_original_inode_in_place(self):
        self.control.change('os.replace(stage,destination)', "destination.write_bytes(data);os.unlink(stage)")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-force-distinct-private-inode'))

    def test_force_cannot_damage_original_inode_before_atomic_replacement(self):
        self.control.change('# ORIGINAL_DAMAGE', "destination.write_bytes(b'changed original inode')")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-force-original-inode-preserved'))

    def test_forced_restoration_requires_exact_plaintext(self):
        self.control.change('# WRONG_RESTORED', "if action=='decrypt':data=b'wrong restored bytes'")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'decrypt-force-bytes-match'))

    def test_forced_output_requires_private_mode(self):
        self.control.change('# WRONG_MODE', 'destination.chmod(0o644)')
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-force-distinct-private-inode'))

    def test_forced_encryption_must_preserve_source(self):
        self.control.change('# SOURCE_DAMAGE', "source.write_bytes(b'changed source')")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-force-source-unchanged'))
        self.assertTrue(any(path.endswith('-backend-invocations.json') for path in result['evidence']))

    def test_forced_publication_must_remove_staging(self):
        self.control.change('# FORCE_STAGING', "(destination.parent/'.lurker-file-leftover').write_bytes(b'partial')")
        result = self.control.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'encrypt-force-staging-absent'))

    def test_successful_cms_requests_require_exact_invocation_counts(self):
        self.control.change('# EXTRA_NATIVE', 'native()')
        result = self.control.execute('openssl')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'backend-invocations-bound'))

    def test_missing_cms_provider_blocks_before_secret_or_installed_cli(self):
        self.control.inputs = replace(self.control.inputs, native_providers={})
        result = self.control.execute('openssl')
        self.assertEqual((result['status'], result['reason'], result['steps']), ('BLOCKED', 'setup', []))
        self.assertEqual(self.control.credential_calls, 0)

    def test_missing_gnupg_blocks_only_its_own_case(self):
        self.control.inputs = replace(self.control.inputs, tools={'python': sys.executable})
        result = self.control.execute('gnupg')
        self.assertEqual((result['status'], result['reason'], result['steps']), ('BLOCKED', 'setup', []))
        self.assertEqual(self.control.credential_calls, 0)
