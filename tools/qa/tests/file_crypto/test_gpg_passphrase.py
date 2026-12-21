from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.file_crypto.file_catalog import gpg_passphrase_recipe
from lurker_lab.suites.file_crypto.gpg_passphrase import gpg_passphrase
import test_workspace as fixtures


SECRETS = ['Private-GPG-entered-fixture-43192876', 'Private-GPG-first-line-fixture-28476193', 'Private-GPG-ignored-line-fixture-19374628']
CLI = r'''import os,pathlib,shutil,subprocess,sys,termios
args=sys.argv[1:]
source,destination=args[-2:]
if '--passphrase' in args:
 tty=open('/dev/tty','r+b',buffering=0)
 flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL)
 termios.tcsetattr(tty,termios.TCSANOW,flags)
 tty.write(b'New passphrase: ' if sys.argv[1]=='encrypt' else b'Passphrase: ');credential=tty.readline().strip();tty.write(b'\n')
 if args[0]=='encrypt':
  tty.write(b'Confirm new passphrase: ');confirmation=tty.readline().strip();tty.write(b'\n')
  if credential!=confirmation:raise SystemExit(4)
else:
 key=pathlib.Path(args[args.index('--passphrase-file')+1])
 credential=key.read_bytes().split(b'\n',1)[0]
 # WRONG_KEYFILE_READ
print(credential.hex(),flush=True)
gpg=shutil.which('gpg')
# BYPASS_SELECTED_GPG
command=[gpg,'--no-options','--batch','--no-tty','--no-symkey-cache','--pinentry-mode','loopback','--passphrase-fd','0','--output',destination]
if args[0]=='encrypt':
 command+=['--cipher-algo','AES256','--s2k-mode','3','--s2k-digest-algo','SHA512','--s2k-cipher-algo','AES256','--s2k-count','65011712','--compress-algo','none','--set-filename','','--symmetric']
else:command+=['--decrypt']
result=subprocess.run([*command,source],input=credential+b'\n')
# LEFT_SOCKET
# MUTATE_SOURCE
raise SystemExit(result.returncode)
'''

GPG = r'''import hashlib,hmac,os,pathlib,sys
args=sys.argv[1:]
credential=sys.stdin.buffer.readline().rstrip(b'\n');print(credential.hex())
source=pathlib.Path(args[-1]);destination=pathlib.Path(args[args.index('--output')+1])
prefix=b'\xc3\x0d'+bytes([4,9,3,10])+b'Salt1234'+bytes([255])+b'\xd2\xe9\x01'
if '--symmetric' in args:
 payload=source.read_bytes()[::-1]
 data=prefix+hmac.digest(credential,payload,'sha256')+payload
 # WRONG_PROFILE
else:
 value=source.read_bytes();payload=value[len(prefix)+32:]
 if not hmac.compare_digest(value[len(prefix):len(prefix)+32],hmac.digest(credential,payload,'sha256')):raise SystemExit(7)
 data=payload[::-1]
 if '--status-fd' in args:
  print('[GNUPG:] DECRYPTION_INFO 2 9 0')
  print('[GNUPG:] DECRYPTION_OKAY')
  # WRONG_REFERENCE
with os.fdopen(os.open(destination,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as output:output.write(data)
# WRONG_MODE
'''


class GnuPGPassphraseCaseTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binary = self.fixture.executable('lurker', CLI)
        self.gpg = self.fixture.executable('native-gpg-fixture', GPG)
        self.payload = self.fixture.root / 'public.pdf'
        self.payload.write_bytes(b'Public GnuPG protocol control.\n' * 20)
        self.expected = {'name': 'public.pdf', 'url': 'https://invalid.example/public.pdf',
                         'bytes': self.payload.stat().st_size, 'sha256': sha256_file(self.payload)}
        archive = self.fixture.root / 'tools.zip'
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable, 'gpg': str(self.gpg)},
                              tools_archive=archive, tools_sha256=packaged['sha256'])

    def installed(self, case, state):
        case.artifact_sha256 = '3' * 64
        case.add_evidence('installed-protocol-fixture', {'kind': 'native-tool-control'})
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def execute(self, host='debian', retained=False):
        def configure(recipe):
            recipe.clear()
            recipe.update(gpg_passphrase_recipe(host))
            recipe['parameters']['input'] = self.expected
        self.case = self.fixture.case('E01', configure, host=host)
        identity = SimpleNamespace(host_id=host, system='Darwin' if host == 'macos' else 'Linux')
        with patch('lurker_lab.suites.file_crypto.gpg_passphrase.installed_candidate', side_effect=self.installed), \
             patch('lurker_lab.suites.file_crypto.gpg_passphrase.secrets.token_urlsafe', side_effect=SECRETS):
            result = self.case.run(lambda item: gpg_passphrase(item, self.inputs, identity, {}, self.payload))
        roots = [self.case.result_root] + ([] if retained else [self.case.work])
        for root in roots:
            for path in root.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    for secret in SECRETS:
                        self.assertNotIn(secret.encode(), data, str(path))
                        self.assertNotIn(secret.encode().hex().encode(), data, str(path))
        if not retained:
            for name in ('payload', 'home', 'tmp'):
                self.assertFalse((self.case.work / name).exists())
        return result

    def test_separate_passphrase_and_keyfile_runs_require_five_exact_restorations_and_native_confinement(self):
        result = self.execute()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(result['steps'][-1]['id'], 'cleanup-complete')
        self.assertEqual(self.payload.read_bytes(), b'Public GnuPG protocol control.\n' * 20)

    def test_mac_recipe_checks_the_full_passphrase_and_keyfile_sequence(self):
        self.assertEqual(self.execute(host='macos')['status'], 'PASS')

    def test_missing_gnupg_blocks_this_case_before_an_installed_product_operation(self):
        self.inputs = replace(self.inputs, tools={key: value for key, value in self.inputs.tools.items() if key != 'gpg'})
        result = self.execute()
        self.assertEqual((result['status'], result['reason'], result['steps']), ('BLOCKED', 'setup', []))

    def test_combining_all_keyfile_lines_cannot_pass_its_passphrase_restoration(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_KEYFILE_READ', "credential=b''.join(key.read_bytes().splitlines())"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'keyfile-decrypt-exit'))

    def test_keyfile_decryption_must_also_ignore_trailing_lines(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_KEYFILE_READ', "if args[0]=='decrypt':credential=key.read_bytes().splitlines()[1]"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'keyfile-decrypt-file-exit'))

    def test_a_changed_cipher_profile_fails_before_decryption(self):
        self.gpg.write_text(self.gpg.read_text().replace('# WRONG_PROFILE', 'data=data[:3]+bytes([7])+data[4:]'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-packet-profile'))
        self.assertTrue(any(path.endswith('-gpg-isolation.json') for path in result['evidence']))

    def test_reference_decryption_cannot_hide_wrong_plaintext(self):
        self.gpg.write_text(self.gpg.read_text().replace('# WRONG_REFERENCE', "data=b'wrong reference plaintext'"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-reference-byte-match'))

    def test_embedded_status_text_cannot_prove_the_payload_cipher(self):
        self.gpg.write_text(self.gpg.read_text().replace("print('[GNUPG:] DECRYPTION_INFO 2 9 0')", "print('prefix [GNUPG:] DECRYPTION_INFO 2 9 0 suffix')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-reference-cipher-profile'))

    def test_reference_requires_completion_before_plaintext_comparison(self):
        self.gpg.write_text(self.gpg.read_text().replace("print('[GNUPG:] DECRYPTION_OKAY')", "data=b'wrong'"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-reference-authenticated'))

    def test_conflicting_cipher_profiles_cannot_pass(self):
        self.gpg.write_text(self.gpg.read_text().replace('# WRONG_REFERENCE', "print('[GNUPG:] DECRYPTION_INFO 0 9 2')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-reference-cipher-profile'))

    def test_world_readable_product_plaintext_is_a_failure(self):
        self.gpg.write_text(self.gpg.read_text().replace('# WRONG_MODE', "if '--decrypt' in args and '--status-fd' not in args:destination.chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'passphrase-restored-private'))

    def test_bypassing_the_selected_native_gpg_fails_the_invocation_proof(self):
        self.binary.write_text(self.binary.read_text().replace('# BYPASS_SELECTED_GPG', 'gpg=' + repr(str(self.gpg))))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'gpg-invocations-confined'))

    def test_a_leftover_socket_retains_private_credentials_and_the_host_ownership(self):
        fault = """if args[0]=='decrypt' and '--passphrase-file' in args:
 import socket
 previous=os.getcwd();os.chdir(os.environ['TMPDIR'])
 s=socket.socket(socket.AF_UNIX);s.bind('S.fixture');s.close()
 os.chdir(previous)"""
        self.binary.write_text(self.binary.read_text().replace('# LEFT_SOCKET', fault))
        result = self.execute(retained=True)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'unknown'))
        self.assertEqual(result['steps'][-1]['id'], 'private-services-absent')
        self.assertTrue(self.case.retained)
        self.assertTrue((self.case.work / 'payload/shared-keyfile').is_file())
