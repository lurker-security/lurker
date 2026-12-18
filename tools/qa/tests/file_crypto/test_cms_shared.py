"""E06 protocol and failure controls with explicit inert CLI/reference fixtures."""

from dataclasses import replace
import inspect
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.file_crypto.cms_shared import cms_shared
from lurker_lab.suites.file_crypto.file_catalog import CMS_KEY_LENGTH_DIAGNOSTIC, cms_shared_recipe
from file_crypto import test_cms_metadata as metadata
import test_workspace as fixtures


PASSWORD = 'Private-CMS-E06-password-control-49271863'
KEY = bytes(range(32))
CRYPTO = r'''
def crypt(data,secret,mode,action):
 import hmac
 if action=='encrypt':
  payload=data[::-1];recipient=password_recipient() if mode=='passphrase' else key_recipient()
  result=envelope(recipient,payload=payload)
  # Keep the inert authenticator in the CMS tag field, outside encrypted content.
  result=result[:-16]+hmac.digest(secret,payload,'sha256')[:16]
  # WRONG_PROFILE
  return result
 auth=decode(data).children[1].children[0]
 payload=bytes(auth.children[2].children[2].value)
 if not hmac.compare_digest(bytes(auth.children[3].value),hmac.digest(secret,payload,'sha256')[:16]):raise ValueError('inert credential refusal')
 return payload[::-1]
'''

CLI = r'''
import os,pathlib,shutil,subprocess,sys,termios
args=sys.argv[1:];action=args[0];source,destination=map(pathlib.Path,args[-2:]);os.umask(0o077)
openssl=shutil.which('openssl')
subprocess.run([openssl,'version'],check=True,stdout=subprocess.DEVNULL)
subprocess.run([openssl,'info','-modulesdir'],check=True,stdout=subprocess.DEVNULL)
if '--passphrase' in args:
 mode='passphrase';tty=open('/dev/tty','r+b',buffering=0)
 flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL);termios.tcsetattr(tty,termios.TCSANOW,flags)
 tty.write(b'New passphrase: ' if sys.argv[1]=='encrypt' else b'Passphrase: ');secret=tty.readline().rstrip(b'\n');tty.write(b'\n')
 if action=='encrypt':
  tty.write(b'Confirm new passphrase: ');confirmation=tty.readline().rstrip(b'\n');tty.write(b'\n')
  if confirmation!=secret:raise SystemExit(2)
else:
 mode='key';raw=pathlib.Path(args[args.index('--key-file')+1]).read_bytes()
 if len(raw)==32:secret=raw
 else:
  text=raw[:-2] if raw.endswith(b'\r\n') else raw[:-1] if raw.endswith(b'\n') else raw
  if len(text)!=64:
   print(KEY_DIAGNOSTIC,file=sys.stderr)
   # FAILED_OUTPUT
   # STAGING_FILE
   raise SystemExit(2)
  secret=bytes.fromhex(text.decode('ascii'))
  # WRONG_HEX
print(secret.hex(),flush=True)
data=crypt(source.read_bytes(),secret,mode,action)
# WRONG_RESTORED
destination.write_bytes(data);destination.chmod(0o600)
# WRONG_MODE
'''.replace('KEY_DIAGNOSTIC', repr(CMS_KEY_LENGTH_DIAGNOSTIC))

REFERENCE = r'''
import hashlib,json,os,pathlib,sys
def main(argv=None):
 path=pathlib.Path((sys.argv[1:] if argv is None else argv)[0]);raw=path.read_bytes();r=json.loads(raw)
 secret=pathlib.Path(r['credential']).read_bytes()
 if r['mode']=='passphrase':secret=secret.rstrip(b'\n')
 data=pathlib.Path(r['input']).read_bytes();restored=crypt(data,secret,r['mode'],'decrypt')
 # WRONG_REFERENCE
 out=pathlib.Path(r['output']);out.write_bytes(restored);out.chmod(0o600)
 proof={'schema':1,'request_sha256':hashlib.sha256(raw).hexdigest(),'library':r['library'],'action':'decrypt','mode':r['mode'],
        'input_bytes':len(data),'output_bytes':len(restored),'output_sha256':hashlib.sha256(restored).hexdigest()}
 # WRONG_PROOF
 p=pathlib.Path(r['observation']);p.write_text(json.dumps(proof));p.chmod(0o600)
 return 0
'''


def inert_crypto():
    constants = {name: getattr(metadata, name) for name in ('AES256_CBC', 'AES256_GCM', 'AES256_WRAP', 'AUTH_ENVELOPE', 'DATA', 'PBKDF2', 'PWRI_KEK')}
    functions = '\n'.join(inspect.getsource(getattr(metadata, name)) for name in
                          ('tlv', 'object_id', 'algorithm', 'key_recipient', 'password_recipient', 'envelope'))
    return 'from lurker_lab.suites.file_crypto.cms_ber import decode\n' + '\n'.join(name + '=' + repr(value) for name, value in constants.items()) + '\n' + functions + CRYPTO


class CMSSharedCaseTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.openssl = self.fixture.executable('openssl-native', 'print("OpenSSL 3.5.4 native fixture")')
        library = self.fixture.root / 'libcrypto-fixture'
        library.write_bytes(b'inert library selection fixture')
        self.provider = {'executable': str(self.openssl), 'library': {'path': str(library), 'sha256': sha256_file(library), 'version': '3.5.4'}}
        archive = self.fixture.root / 'tools.zip'
        package_tools(archive)
        stub = inert_crypto() + REFERENCE
        target = self.fixture.root / 'fixture-tools.zip'
        with zipfile.ZipFile(archive) as original, zipfile.ZipFile(target, 'w') as output:
            for item in original.infolist():
                output.writestr(item, stub.encode() if item.filename == 'lurker_lab/suites/file_crypto/cms_reference.py' else original.read(item.filename))
        self.archive = target
        self.inputs = replace(self.fixture.inputs, tools={'python': sys.executable, 'openssl': str(self.openssl)},
                              tools_archive=target, tools_sha256=sha256_file(target), native_providers={'file.cms-shared': self.provider})
        self.binary = self.fixture.executable('lurker', 'import sys\nsys.path.insert(0,' + repr(str(target)) + ')\n' + inert_crypto() + CLI)
        self.payload = self.fixture.root / 'public.pdf'
        self.payload.write_bytes(b'Public CMS E06 fixture payload.\n' * 20)
        self.expected = {'name': 'public.pdf', 'url': 'https://invalid.example/public.pdf', 'bytes': self.payload.stat().st_size, 'sha256': sha256_file(self.payload)}

    def installed(self, case, state):
        case.artifact_sha256 = '3' * 64
        case.add_evidence('installed-protocol-fixture', {'kind': 'inert-tool-control'})
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def execute(self, host='debian'):
        def configure(recipe):
            recipe.clear()
            recipe.update(cms_shared_recipe(host))
            recipe['parameters']['input'] = self.expected
        self.case = self.fixture.case('E01', configure, host=host)
        identity = SimpleNamespace(host_id=host, system='Darwin' if host == 'macos' else 'Linux')
        with patch('lurker_lab.suites.file_crypto.cms_shared.installed_candidate', side_effect=self.installed), \
             patch('lurker_lab.suites.file_crypto.cms_shared.secrets.token_urlsafe', return_value=PASSWORD), \
             patch('lurker_lab.suites.file_crypto.cms_shared.secrets.token_bytes', return_value=KEY):
            result = self.case.run(lambda case: cms_shared(case, self.inputs, identity, {}, self.payload))
        self.assertIn(result['cleanup'], {'clean', 'not-needed'}, result['steps'][-1]['id'] if result['steps'] else 'no-steps')
        for root in (self.case.result_root, self.case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    for secret in (PASSWORD.encode(), PASSWORD.encode().hex().encode(), KEY, KEY.hex().encode(), KEY.hex().upper().encode()):
                        self.assertNotIn(secret, data, str(path))
        return result

    def change_reference(self, marker, code):
        rewritten = self.fixture.root / 'changed-tools.zip'
        with zipfile.ZipFile(self.archive) as original, zipfile.ZipFile(rewritten, 'w') as output:
            for item in original.infolist():
                data = original.read(item.filename)
                if item.filename == 'lurker_lab/suites/file_crypto/cms_reference.py':
                    data = data.replace(marker.encode(), code.encode())
                output.writestr(item, data)
        self.inputs = replace(self.inputs, tools_archive=rewritten, tools_sha256=sha256_file(rewritten))

    def test_passphrase_raw_and_hex_envelopes_require_eight_restorations_and_bound_queries(self):
        result = self.execute()
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])

    def test_mac_requires_the_invalid_key_length_refusal(self):
        result = self.execute('macos')
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])
        self.assertTrue((self.case.work / 'invalid-key').is_dir())
        self.assertIn('invalid-key-diagnostic', [step['id'] for step in result['steps']])

    def test_mac_rejects_partial_output_after_an_invalid_key(self):
        self.binary.write_text(self.binary.read_text().replace('# FAILED_OUTPUT', "destination.write_bytes(b'partial')"))
        result = self.execute('macos')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'invalid-key-output-absent'))

    def test_wrong_hex_decoding_fails_cross_representation_restoration(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_HEX', 'secret=bytes(32)'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'raw-key-hex-decrypt-exit'))

    def test_invalid_length_refusal_must_not_leave_output(self):
        self.binary.write_text(self.binary.read_text().replace('# FAILED_OUTPUT', "destination.write_bytes(b'partial')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'invalid-key-output-absent'))

    def test_invalid_length_refusal_must_not_leave_staging(self):
        self.binary.write_text(self.binary.read_text().replace('# STAGING_FILE', "(destination.parent/'.lurker-file-leftover').write_bytes(b'partial')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'private-staging-absent'))

    def test_reference_request_digest_is_required_even_when_plaintext_matches(self):
        self.change_reference('# WRONG_PROOF', "proof['request_sha256']='0'*64")
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-reference-proof'))

    def test_reference_plaintext_has_its_own_byte_comparison(self):
        self.change_reference('# WRONG_REFERENCE', "restored=b'wrong bytes'")
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-reference-byte-match'))

    def test_world_readable_ciphertext_fails_its_permission_check(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_MODE', "if action=='encrypt':destination.chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-cipher-private'))

    def test_content_profile_is_checked_at_its_structural_position(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_PROFILE',
                               "result=envelope(recipient,cipher='2.16.840.1.101.3.4.1.6',payload=payload)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-cms-profile'))

    def test_missing_provider_blocks_before_installed_cli_or_secret_generation(self):
        self.inputs = replace(self.inputs, native_providers={})
        result = self.execute()
        self.assertEqual((result['status'], result['reason'], result['steps']), ('BLOCKED', 'setup', []))
        self.assertEqual(result['cleanup'], 'not-needed')

    def test_changed_executable_version_blocks_before_credentials(self):
        self.openssl.write_text(self.openssl.read_text().replace('3.5.4', '3.5.5'))
        result = self.execute()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertNotIn('credentials-private', [step['id'] for step in result['steps']])

    def test_invalid_key_refusal_requires_the_frozen_diagnostic(self):
        self.binary.write_text(self.binary.read_text().replace(CMS_KEY_LENGTH_DIAGNOSTIC, 'different diagnostic'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'invalid-key-diagnostic'))
