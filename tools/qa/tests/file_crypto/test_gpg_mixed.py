"""E05 fault controls use inert cryptography and an inert CLI boundary."""

from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.suites.file_crypto.file_catalog import GPG_WRONG_PASSPHRASE, gpg_mixed_recipe
from lurker_lab.suites.file_crypto.gpg_mixed import gpg_mixed
from file_crypto import test_gpg_recipients as recipient_controls
from file_crypto import test_gpg_recipients_fixture as fixtures
from file_crypto.test_gpg_keyring import LISTING


SECRETS = ['Private-E05-first-line-credential-49183726', 'Private-E05-ignored-tail-58264913', 'Private-E05-wrong-credential-67193842']
CLI = r'''import os,pathlib,shutil,subprocess,sys,termios
args=sys.argv[1:];source,destination=args[-2:];gpg=shutil.which('gpg');os.umask(0o077)
credential=None
if '--passphrase-file' in args:
 key=pathlib.Path(args[args.index('--passphrase-file')+1]);credential=key.read_bytes().split(b'\n',1)[0]
 # WRONG_FIRST_LINE
elif '--passphrase' in args:
 tty=open('/dev/tty','r+b',buffering=0);flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL)
 termios.tcsetattr(tty,termios.TCSANOW,flags);tty.write(b'Passphrase: ');credential=tty.readline().rstrip(b'\n');tty.write(b'\n')
if credential is not None:print(credential.hex(),flush=True)
command=[gpg,'--no-options','--batch','--no-tty','--no-symkey-cache','--no-auto-key-retrieve','--auto-key-locate','clear','--output',destination]
if credential is not None:command+=['--pinentry-mode','loopback','--passphrase-fd','0']
else:command+=['--pinentry-mode','cancel']
if args[0]=='encrypt':
 command+=['--trust-model','always','--require-pqc-encryption','--compress-algo','none','--set-filename','',
           '--symmetric','--s2k-mode','3','--s2k-digest-algo','SHA512','--s2k-cipher-algo','AES256','--s2k-count','65011712']
 for index,value in enumerate(args):
  if value=='--recipient':command+=['--recipient-file',args[index+1]]
 command+=['--encrypt']
else:command+=['--decrypt']
result=subprocess.run([*command,source],input=credential+b'\n' if credential is not None else None)
if result.returncode and credential is not None:
 print(DIAGNOSTIC,file=sys.stderr)
 # LEFT_FAILED_OUTPUT
 # LEFT_STAGING_FILE
# WRONG_MODE
# WRONG_RESTORED
raise SystemExit(result.returncode)
'''.replace('DIAGNOSTIC', repr(GPG_WRONG_PASSPHRASE))

CRYPTO = r'''else:
 import hmac
 destination=pathlib.Path(args[args.index('--output')+1]);source=pathlib.Path(args[-1]);marker=b'INERT-MIXED-PAYLOAD\x00'
 credential=sys.stdin.buffer.readline().rstrip(b'\n') if '--passphrase-fd' in args else None
 if credential is not None:print(credential.hex(),flush=True)
 if '--encrypt' in args:
  body=b'\x03KeyID123\x08wrapped-key';count=args.count('--recipient-file')
  symmetric=bytes([4,9,3,10])+b'Salt1234'+bytes([255])+bytes(33)
  # WRONG_PROFILE
  prefix=bytes([0xc3,len(symmetric)])+symmetric+(bytes([0xc1,len(body)])+body)*count+b'\xd2\xff'+(4096).to_bytes(4,'big')+b'\x01'
  payload=source.read_bytes()[::-1];data=prefix+marker+hmac.digest(credential,payload,'sha256')+payload
 else:
  expected,payload=source.read_bytes().split(marker,1)[1][:32],source.read_bytes().split(marker,1)[1][32:]
  if credential is not None:
   if not hmac.compare_digest(expected,hmac.digest(credential,payload,'sha256')):raise SystemExit(7)
  elif not (home/'private-keys-v1.d/primary.key').is_file():raise SystemExit(8)
  data=payload[::-1]
  if '--status-fd' in args:print('[GNUPG:] DECRYPTION_INFO 2 9 0')
 with os.fdopen(os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as output:output.write(data)
'''


class GnuPGMixedCaseTests(unittest.TestCase):
    def setUp(self):
        self.control = recipient_controls.GnuPGRecipientCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        self.binary, self.gpg, self.inputs = self.control.binary, self.control.gpg, self.control.inputs
        self.binary.write_text('#!' + self.inputs.tools['python'] + '\n' + CLI)
        self.gpg.write_text('#!' + self.inputs.tools['python'] + '\n' + fixtures.GPG.replace('LISTING', repr(LISTING)).replace('else:raise SystemExit(7)', CRYPTO))

    def execute(self, host='debian'):
        def configure(recipe):
            recipe.clear()
            recipe.update(gpg_mixed_recipe(host))
            recipe['parameters']['input'] = self.control.expected
        case = self.control.fixture.case('E01', configure, host=host)
        self.control.case = self.case = case
        identity = SimpleNamespace(host_id=host, system='Darwin' if host == 'macos' else 'Linux')
        with patch('lurker_lab.suites.file_crypto.gpg_mixed.installed_candidate', side_effect=self.control.installed), \
             patch('lurker_lab.suites.file_crypto.gpg_mixed.secrets.token_urlsafe', side_effect=SECRETS):
            result = case.run(lambda item: gpg_mixed(item, self.inputs, identity, {}, self.control.payload))
        self.assertEqual(result['cleanup'], 'clean')
        self.assertFalse(Path(read_json(case.work / 'gpg-recipient-fixture.json')['path']).exists())
        for root in (case.result_root, case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    for secret in SECRETS:
                        self.assertNotIn(secret.encode(), path.read_bytes(), str(path))
                        self.assertNotIn(secret.encode().hex().encode(), path.read_bytes(), str(path))
        return result

    def test_mixed_envelope_requires_seven_exact_restorations_and_wrong_passphrase_refusal(self):
        result = self.execute()
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])
        self.assertEqual(result['steps'][-1]['id'], 'cleanup-complete')

    def test_mac_requires_the_empty_keyring_wrong_passphrase_refusal(self):
        result = self.execute('macos')
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])
        self.assertTrue((self.case.work / 'wrong-decrypt').is_dir())
        self.assertIn('wrong-passphrase-diagnostic', [step['id'] for step in result['steps']])

    def test_mac_rejects_partial_plaintext_on_wrong_passphrase(self):
        self.binary.write_text(self.binary.read_text().replace('# LEFT_FAILED_OUTPUT', "pathlib.Path(destination).write_bytes(b'partial')"))
        result = self.execute('macos')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-output-absent'))

    def test_combining_keyfile_lines_cannot_pass_the_entered_first_line_restoration(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_FIRST_LINE', "credential=key.read_bytes().replace(b'\\n',b'')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'shared-passphrase-decrypt-exit'))

    def test_wrong_s2k_hash_fails_the_mixed_packet_profile(self):
        self.gpg.write_text(self.gpg.read_text().replace('# WRONG_PROFILE', 'symmetric=symmetric[:3]+bytes([2])+symmetric[4:]'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'mixed-recipient-profile'))

    def test_accepting_the_wrong_passphrase_cannot_pass_its_refusal_assertion(self):
        self.gpg.write_text(self.gpg.read_text().replace("if not hmac.compare_digest(expected,hmac.digest(credential,payload,'sha256')):raise SystemExit(7)", 'if False:raise SystemExit(7)'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-decrypt-exit'))

    def test_wrong_credential_exit_without_the_frozen_diagnostic_is_insufficient(self):
        self.binary.write_text(self.binary.read_text().replace(repr(GPG_WRONG_PASSPHRASE), repr('Other inert diagnostic')))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-passphrase-diagnostic'))

    def test_failed_decryption_must_not_publish_partial_plaintext(self):
        self.binary.write_text(self.binary.read_text().replace('# LEFT_FAILED_OUTPUT', "pathlib.Path(destination).write_bytes(b'partial')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-output-absent'))

    def test_failed_decryption_must_not_leave_a_private_staging_file(self):
        self.binary.write_text(self.binary.read_text().replace('# LEFT_STAGING_FILE', "(pathlib.Path(destination).parent/'.lurker-file-leftover').write_bytes(b'partial')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'private-staging-absent'))

    def test_bob_restore_is_compared_independently(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_RESTORED',
                              "if args[0]=='decrypt' and pathlib.Path(os.environ['HOME']).name=='bob':pathlib.Path(destination).write_bytes(b'wrong')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'mixed-bob-restored-byte-match'))

    def test_mixed_ciphertext_permissions_are_observed_as_produced(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_MODE', "if args[0]=='encrypt':pathlib.Path(destination).chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'mixed-cipher-private'))
