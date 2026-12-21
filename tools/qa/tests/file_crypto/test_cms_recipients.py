"""E07 ordered protocol assertions with explicitly inert crypto boundaries."""

from dataclasses import replace
import inspect
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.file_crypto.cms_recipients import cms_recipients
from lurker_lab.suites.file_crypto.file_catalog import cms_recipient_recipe
from file_crypto import test_cms_certificates as generation
from file_crypto import test_cms_metadata as metadata
from file_crypto import test_cms_shared as shared


CRYPTO = r'''
def crypt(data,secret,mode,action):
 if action=='encrypt':
  recipients=[rsa_recipient(),ecdh_recipient()]
  # WRONG_RECIPIENTS
  return envelope(b''.join(recipients),payload=data[::-1])
 return bytes(decode(data).children[1].children[0].children[2].children[2].value)[::-1]
'''

CLI = r'''
import os,pathlib,shutil,subprocess,sys
a=sys.argv[1:];action=a[0];source,destination=map(pathlib.Path,a[-2:]);os.umask(0o077)
openssl=shutil.which('openssl')
subprocess.run([openssl,'version'],check=True,stdout=subprocess.DEVNULL)
if action=='encrypt':
 subprocess.run([openssl,'info','-modulesdir'],check=True,stdout=subprocess.DEVNULL)
 certificates=[pathlib.Path(a[index+1]) for index,value in enumerate(a) if value=='--recipient']
 assert [path.stem for path in certificates]==['alice','bob']
 secret=b''
 data=crypt(source.read_bytes(),secret,'recipient',action)
else:
 key=pathlib.Path(a[a.index('--private-key')+1]);match=[]
 if '--certificate' in a:
  certificate=pathlib.Path(a[a.index('--certificate')+1])
  assert key.stem==certificate.stem=='bob'
  match=['-recip',str(certificate)]
 else:assert key.stem=='alice'
 secret=key.read_bytes();print(secret.hex(),flush=True)
 result=subprocess.run([openssl,'cms','-binary','-in',str(source),'-out',str(destination),'-decrypt','-inform','DER',
                        '-inkey',str(key),*match])
 if result.returncode:raise SystemExit(2)
 data=destination.read_bytes()
# WRONG_PLAINTEXT
destination.write_bytes(data);destination.chmod(0o600)
# WRONG_MODE
'''


def inert_crypto():
    names = ('EC_PUBLIC_KEY', 'RSA_OAEP', 'SHA256')
    constants = '\n'.join(name + '=' + repr(getattr(metadata, name)) for name in names)
    functions = '\n'.join(inspect.getsource(getattr(metadata, name))
                          for name in ('certificate_id', 'rsa_recipient', 'ecdh_recipient'))
    return shared.inert_crypto() + '\n' + constants + '\n' + functions + CRYPTO


class CMSRecipientCaseTests(unittest.TestCase):
    def setUp(self):
        self.generation = generation.CMSCertificateFixtureTests()
        self.generation.setUp()
        self.addCleanup(self.generation.doCleanups)
        self.fixture = self.generation.fixture
        self.openssl = self.generation.openssl
        crypto_command = "elif a[0]=='cms':output.write_bytes(crypt(value('-in').read_bytes(),b'','recipient','decrypt'))\nelse:raise SystemExit(2)"
        bootstrap = 'import sys\nsys.path.insert(0,' + repr(str(self.generation.inputs.tools_archive)) + ')\n'
        self.openssl.write_text(self.openssl.read_text().split('\n', 1)[0] + '\n' + bootstrap + inert_crypto()
                               + generation.OPENSSL.replace('else:raise SystemExit(2)', crypto_command))
        self.original_archive = self.generation.inputs.tools_archive
        self.archive = self.fixture.root / 'inert-reference-tools.zip'
        self.reference = inert_crypto() + shared.REFERENCE
        self.write_reference(self.reference)
        self.inputs = replace(self.generation.inputs, tools_archive=self.archive, tools_sha256=sha256_file(self.archive))
        self.binary = self.fixture.executable('lurker-inert', 'import sys\nsys.path.insert(0,' + repr(str(self.archive)) + ')\n' + inert_crypto() + CLI)
        self.payload = self.fixture.root / 'public.pdf'
        self.payload.write_bytes(b'Public CMS E07 control payload.\n' * 20)
        self.expected = {'name': 'public.pdf', 'url': 'https://invalid.example/public.pdf', 'bytes': self.payload.stat().st_size,
                         'sha256': sha256_file(self.payload)}

    def write_reference(self, code):
        with zipfile.ZipFile(self.original_archive) as original, zipfile.ZipFile(self.archive, 'w') as output:
            for item in original.infolist():
                output.writestr(item, code.encode() if item.filename == 'lurker_lab/suites/file_crypto/cms_reference.py' else original.read(item.filename))

    def change_reference(self, marker, code):
        self.write_reference(self.reference.replace(marker, code))
        self.inputs = replace(self.inputs, tools_sha256=sha256_file(self.archive))

    def installed(self, case, state):
        case.artifact_sha256 = '3' * 64
        case.add_evidence('installed-protocol-fixture', {'kind': 'inert-tool-control'})
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def execute(self, host='debian'):
        def configure(recipe):
            recipe.clear()
            recipe.update(cms_recipient_recipe(host))
            recipe['parameters']['input'] = self.expected
        self.case = self.fixture.case('E01', configure, host=host)
        identity = SimpleNamespace(host_id=host, system='Darwin' if host == 'macos' else 'Linux')
        with patch('lurker_lab.suites.file_crypto.cms_recipients.installed_candidate', side_effect=self.installed):
            result = self.case.run(lambda case: cms_recipients(case, self.inputs, identity, {}, self.payload))
        self.assertIn(result['cleanup'], {'clean', 'not-needed'})
        for root in (self.case.result_root, self.case.work):
            for path in root.rglob('*'):
                if path.is_file():
                    for secret in (generation.TOKEN.encode(), generation.TOKEN.encode().hex().encode()):
                        self.assertNotIn(secret, path.read_bytes(), str(path))
        return result

    def test_rsa_and_ec_require_four_restorations_and_bound_queries(self):
        result = self.execute()
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])

    def test_mac_checks_both_certificate_recipient_profiles(self):
        result = self.execute('macos')
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])

    def test_certificate_and_private_key_routes_are_distinct(self):
        self.binary.write_text(self.binary.read_text().replace("'-inkey',str(key),*match", "'-inkey',str(key)"))
        result = self.execute('gentoo')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cms-invocations-bound'))

    def test_missing_provider_blocks_before_key_generation(self):
        self.inputs = replace(self.inputs, native_providers={})
        result = self.execute()
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'setup', 'not-needed'))

    def test_certificate_generation_failure_stops_before_any_product_operation(self):
        self.openssl.write_text(self.openssl.read_text().replace('# FAIL_GENERATION',
                               "if a[0]=='req' and value('-out').stem=='bob':raise SystemExit(9)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'fixture-bob-certificate-exit'))

    def test_two_rsa_recipients_cannot_replace_the_required_pair(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_RECIPIENTS', 'recipients=[rsa_recipient(),rsa_recipient()]'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cms-recipient-profile'))

    def test_rsa_oaep_requires_sha256(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_RECIPIENTS',
                               "recipients[0]=rsa_recipient('1.3.14.3.2.26')"))
        result = self.execute('gentoo')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cms-recipient-profile'))

    def test_an_absent_recipient_fails_before_any_decryption(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_RECIPIENTS', 'recipients=recipients[:1]'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cms-recipient-profile'))

    def test_bobs_cli_plaintext_requires_its_own_byte_comparison(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_PLAINTEXT', "if action=='decrypt' and key.stem=='bob':data=b'wrong bytes'"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'bob-restored-byte-match'))

    def test_reference_plaintext_requires_its_own_byte_comparison(self):
        self.change_reference('# WRONG_REFERENCE', "restored=b'wrong reference bytes'")
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'alice-reference-byte-match'))

    def test_reference_proof_must_bind_the_original_request(self):
        self.change_reference('# WRONG_PROOF', "proof['request_sha256']='0'*64")
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'alice-reference-proof'))

    def test_changed_private_credentials_are_detected_before_cleanup(self):
        self.change_reference('# WRONG_PROOF', "pathlib.Path(r['credential']).write_bytes(b'changed inert private credential')")
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'source-unchanged'))

    def test_ciphertext_permissions_must_remain_private(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_MODE', "if action=='encrypt':destination.chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'cipher-private'))
