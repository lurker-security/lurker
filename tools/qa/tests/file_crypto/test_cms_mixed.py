"""E08 protocol and predefined failure controls with inert crypto boundaries."""

from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.file_crypto.cms_mixed import cms_mixed
from lurker_lab.suites.file_crypto.file_catalog import CMS_WRONG_PASSPHRASE, cms_mixed_recipe
from file_crypto import test_cms_certificates as generation
from file_crypto import test_cms_recipients as recipients
from file_crypto import test_cms_shared as shared


PASSWORD = 'Private-CMS-E08-password-control-94382716'
WRONG = 'Private-CMS-E08-wrong-password-control-61728493'
KEY = bytes(range(32))
CRYPTO = r'''
def crypt(data,secret,mode,action):
 import hmac
 if action=='encrypt':
  payload=data[::-1]
  shared_recipient=key_recipient();shared_recipient=shared_recipient[:-40]+hmac.digest(shared_key,payload,'sha256')+bytes(8)
  password=password_recipient();password=password[:-48]+hmac.digest(secret,payload,'sha256')+bytes(16)
  # WRONG_PASSWORD_PROFILE
  recipients=[kem_recipient(),kem_recipient(kem=ML_KEM_1024),shared_recipient,password]
  # WRONG_RECIPIENTS
  return envelope(b''.join(recipients),payload=payload)
 auth=decode(data).children[1].children[0];payload=bytes(auth.children[2].children[2].value)
 if mode in ('key','passphrase'):
  tag=162 if mode=='key' else 163
  recipient=next(node for node in auth.children[1].children if node.tag==tag)
  if not hmac.compare_digest(bytes(recipient.children[-1].value)[:32],hmac.digest(secret,payload,'sha256')):
   raise ValueError('inert credential refusal')
 return payload[::-1]
'''

CLI = r'''
import os,pathlib,shutil,subprocess,sys,termios
a=sys.argv[1:];action=a[0];source,destination=map(pathlib.Path,a[-2:]);os.umask(0o077)
openssl=shutil.which('openssl');subprocess.run([openssl,'version'],check=True,stdout=subprocess.DEVNULL)
if action=='decrypt' and '--private-key' in a:
 key=pathlib.Path(a[a.index('--private-key')+1]);certificate=pathlib.Path(a[a.index('--certificate')+1]);mode='recipient'
 assert key.stem==certificate.stem and key.stem in ('alice','bob')
 result=subprocess.run([openssl,'cms','-binary','-in',str(source),'-out',str(destination),'-decrypt','-inform','DER',
                        '-inkey',str(key),'-recip',str(certificate)])
 if result.returncode:raise SystemExit(2)
 data=destination.read_bytes()
else:
 subprocess.run([openssl,'info','-modulesdir'],check=True,stdout=subprocess.DEVNULL)
 if '--passphrase' in a:
  mode='passphrase';tty=open('/dev/tty','r+b',buffering=0)
  flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL);termios.tcsetattr(tty,termios.TCSANOW,flags)
  tty.write(b'New passphrase: ' if sys.argv[1]=='encrypt' else b'Passphrase: ');secret=tty.readline().rstrip(b'\n');tty.write(b'\n')
  if action=='encrypt':
   tty.write(b'Confirm new passphrase: ');confirmation=tty.readline().rstrip(b'\n');tty.write(b'\n')
   if confirmation!=secret:raise SystemExit(2)
 else:mode='key';secret=pathlib.Path(a[a.index('--key-file')+1]).read_bytes()
 if action=='encrypt':
  shared_key=pathlib.Path(a[a.index('--key-file')+1]).read_bytes()
  certificates=[pathlib.Path(a[index+1]) for index,value in enumerate(a) if value=='--recipient']
  assert [path.stem for path in certificates]==['alice','bob']
 print(secret.hex(),flush=True)
 try:data=crypt(source.read_bytes(),secret,mode,action)
 except ValueError:
  print(WRONG_DIAGNOSTIC,file=sys.stderr)
  # ACCEPT_WRONG
  # PARTIAL_OUTPUT
  # STAGING_FILE
  raise SystemExit(2)
# WRONG_PLAINTEXT
destination.write_bytes(data);destination.chmod(0o600)
# WRONG_MODE
'''.replace('WRONG_DIAGNOSTIC', repr(CMS_WRONG_PASSPHRASE['unlock']))


def inert_crypto():
    return recipients.inert_crypto() + CRYPTO


class CMSMixedCaseTests(unittest.TestCase):
    def setUp(self):
        self.control = recipients.CMSRecipientCaseTests()
        self.control.setUp()
        self.addCleanup(self.control.doCleanups)
        self.fixture = self.control.fixture
        self.original_archive = self.control.original_archive
        self.archive = self.fixture.root / 'mixed-inert-tools.zip'
        self.reference = inert_crypto() + shared.REFERENCE
        self.write_reference(self.reference)
        self.inputs = replace(self.control.inputs, tools_archive=self.archive, tools_sha256=sha256_file(self.archive))
        code = 'import sys\nsys.path.insert(0,' + repr(str(self.archive)) + ')\n' + inert_crypto() + CLI
        self.binary = self.fixture.executable('lurker-mixed-inert', code)
        self.control.binary = self.binary

    def write_reference(self, code):
        with zipfile.ZipFile(self.original_archive) as original, zipfile.ZipFile(self.archive, 'w') as output:
            for item in original.infolist():
                output.writestr(item, code.encode() if item.filename == 'lurker_lab/suites/file_crypto/cms_reference.py' else original.read(item.filename))

    def change_reference(self, marker, code):
        self.write_reference(self.reference.replace(marker, code))
        self.inputs = replace(self.inputs, tools_sha256=sha256_file(self.archive))

    def execute(self, host='debian'):
        def configure(recipe):
            recipe.clear()
            recipe.update(cms_mixed_recipe(host))
            recipe['parameters']['input'] = self.control.expected
        self.case = self.fixture.case('E01', configure, host=host)
        identity = SimpleNamespace(host_id=host, system='Darwin' if host == 'macos' else 'Linux')
        with patch('lurker_lab.suites.file_crypto.cms_mixed.installed_candidate', side_effect=self.control.installed), \
             patch('lurker_lab.suites.file_crypto.cms_mixed.secrets.token_urlsafe', side_effect=[PASSWORD, WRONG]) as tokens, \
             patch('lurker_lab.suites.file_crypto.cms_mixed.secrets.token_bytes', return_value=KEY):
            result = self.case.run(lambda case: cms_mixed(case, self.inputs, identity, {}, self.control.payload))
        self.token_calls = tokens.call_count
        self.assertIn(result['cleanup'], {'clean', 'not-needed'})
        for root in (self.case.result_root, self.case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    for secret in (PASSWORD.encode(), WRONG.encode(), KEY, KEY.hex().encode(),
                                   PASSWORD.encode().hex().encode(), WRONG.encode().hex().encode(), generation.TOKEN.encode()):
                        self.assertNotIn(secret, data, str(path))
        return result

    def test_one_mixed_envelope_requires_eight_independent_restorations(self):
        result = self.execute()
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])

    def test_mac_rejects_a_distinct_wrong_credential(self):
        result = self.execute('macos')
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])
        self.assertEqual(self.token_calls, 2)
        self.assertTrue((self.case.work / 'wrong-decrypt').is_dir())
        self.assertIn('wrong-passphrase-diagnostic', [step['id'] for step in result['steps']])

    def test_mac_cannot_pass_if_the_wrong_passphrase_succeeds(self):
        self.binary.write_text(self.binary.read_text().replace('# ACCEPT_WRONG', 'raise SystemExit(0)'))
        result = self.execute('macos')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-decrypt-exit'))

    def test_missing_provider_blocks_before_credentials(self):
        self.inputs = replace(self.inputs, native_providers={})
        result = self.execute()
        self.assertEqual((result['status'], result['reason'], self.token_calls), ('BLOCKED', 'setup', 0))

    def test_missing_password_recipient_fails_the_mixed_profile(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_RECIPIENTS', 'recipients=recipients[:3]'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cms-mixed-profile'))

    def test_missing_second_kem_type_cannot_be_hidden_by_shared_credentials(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_RECIPIENTS', 'recipients[1]=kem_recipient()'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cms-mixed-profile'))

    def test_wrong_password_derivation_profile_is_rejected(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_PASSWORD_PROFILE', 'password=password_recipient(iterations=600000)'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cms-mixed-profile'))

    def test_shared_key_plaintext_has_its_own_byte_comparison(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_PLAINTEXT', "if action=='decrypt' and mode=='key':data=b'wrong key restoration'"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'key-restored-byte-match'))

    def test_reference_plaintext_has_its_own_byte_comparison(self):
        self.change_reference('# WRONG_REFERENCE', "restored=b'wrong reference bytes'")
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'alice-reference-byte-match'))

    def test_bobs_reference_proof_must_bind_the_original_request(self):
        self.change_reference('# WRONG_PROOF', "if r.get('certificate','').endswith('bob.crt'):proof['request_sha256']='0'*64")
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'bob-reference-proof'))

    def test_wrong_passphrase_cannot_return_success(self):
        self.binary.write_text(self.binary.read_text().replace('# ACCEPT_WRONG', 'raise SystemExit(0)'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-decrypt-exit'))

    def test_wrong_passphrase_requires_a_frozen_diagnostic(self):
        self.binary.write_text(self.binary.read_text().replace(CMS_WRONG_PASSPHRASE['unlock'], 'different native error'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-passphrase-diagnostic'))

    def test_wrong_passphrase_cannot_leave_partial_plaintext(self):
        self.binary.write_text(self.binary.read_text().replace('# PARTIAL_OUTPUT', "destination.write_bytes(b'partial')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'wrong-output-absent'))

    def test_wrong_passphrase_cannot_leave_private_staging(self):
        self.binary.write_text(self.binary.read_text().replace('# STAGING_FILE', "(destination.parent/'.lurker-file-leftover').write_bytes(b'partial')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'private-staging-absent'))

    def test_ciphertext_permissions_must_be_private(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_MODE', "if action=='encrypt':destination.chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cipher-private'))
