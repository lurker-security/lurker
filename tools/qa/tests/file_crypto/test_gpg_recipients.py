"""Inert CLI and GnuPG controls for E04 assertion ordering and failures."""

from dataclasses import replace
import os
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.file_crypto.gpg_recipients_fixture import GnuPGRecipients
from lurker_lab.suites.file_crypto.file_catalog import gpg_recipient_recipe
from lurker_lab.suites.file_crypto.gpg_recipients import gpg_recipients
from file_crypto import test_gpg_recipients_fixture as recipient_fixtures
from file_crypto.test_gpg_agent_scope import AGENT
from file_crypto.test_gpg_keyring import LISTING
import test_workspace as fixtures


CLI = r'''import os,pathlib,shutil,subprocess,sys
args=sys.argv[1:];gpg=shutil.which('gpg')
# BYPASS_TOOL_WRAPPER
if args[0]=='recipientList':
 result=subprocess.run([gpg,'--no-options','--batch','--with-colons','--with-fingerprint','--list-keys'],capture_output=True)
 if result.returncode:raise SystemExit(result.returncode)
 primary=False
 for line in result.stdout.decode().splitlines():
  fields=line.split(':')
  if fields[0]=='pub':primary=True
  elif fields[0]=='fpr' and primary:
   print(fields[9]+'\tInert public fixture identity');primary=False
 # WRONG_LISTING
 raise SystemExit(0)
source,destination=args[-2:];os.umask(0o077)
command=[gpg,'--no-options','--batch','--no-auto-key-retrieve','--auto-key-locate','clear','--output',destination]
if args[0]=='encrypt':
 command+=['--cipher-algo','AES256','--compress-algo','none','--set-filename','']
 for index,value in enumerate(args):
  if value=='--recipient':
   recipient=args[index+1];fingerprint=len(recipient) in (40,64) and all(c in '0123456789ABCDEF' for c in recipient)
   command+=['--recipient' if fingerprint else '--recipient-file',recipient]
 command+=['--encrypt']
else:command+=['--pinentry-mode','cancel','--decrypt']
result=subprocess.run([*command,source])
# WRONG_MODE
# WRONG_RESTORED
raise SystemExit(result.returncode)
'''

CRYPTO = r'''else:
 destination=pathlib.Path(args[args.index('--output')+1]);source=pathlib.Path(args[-1]);marker=b'INERT-PAYLOAD\x00'
 if '--encrypt' in args:
  count=args.count('--recipient')+args.count('--recipient-file')
  body=b'\x03KeyID123\x12wrapped-key'
  prefix=(bytes([0xc1,len(body)])+body)*count+b'\xd2\xff'+(4096).to_bytes(4,'big')+b'\x01'
  # WRONG_RECIPIENT_PROFILE
  data=prefix+marker+source.read_bytes()[::-1]
 else:
  data=source.read_bytes().split(marker,1)[1][::-1]
  if '--status-fd' in args:print('[GNUPG:] DECRYPTION_INFO 2 9 0\n[GNUPG:] DECRYPTION_OKAY')
 with os.fdopen(os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as output:output.write(data)
'''


class GnuPGRecipientCaseTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.finish)
        self.binary = self.fixture.executable('lurker', CLI)
        code = recipient_fixtures.GPG.replace('LISTING', repr(LISTING)).replace('else:raise SystemExit(7)', CRYPTO)
        self.gpg = self.fixture.executable('gpg', code)
        self.fixture.executable('gpg-agent', AGENT.replace('settimeout(3)', 'settimeout(15)'))
        self.fixture.executable('gpgconf', "import pathlib,sys\na=sys.argv[1:];print(pathlib.Path(a[a.index('--homedir')+1])/'S.gpg-agent')")
        self.payload = self.fixture.root / 'public.pdf'
        self.payload.write_bytes(b'Public E04 inert qualification control.\n' * 20)
        self.expected = {'name': 'public.pdf', 'url': 'https://invalid.example/public.pdf',
                         'bytes': self.payload.stat().st_size, 'sha256': sha256_file(self.payload)}
        archive = self.fixture.root / 'tools.zip'
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools={'python': sys.executable, 'gpg': str(self.gpg)},
                              tools_archive=archive, tools_sha256=packaged['sha256'])

    def finish(self):
        if not hasattr(self, 'case') or not self.case.retained:
            self.fixture.doCleanups()
        else:
            self.fixture.temporary._finalizer.detach()

    def installed(self, case, state):
        case.artifact_sha256 = '3' * 64
        case.add_evidence('installed-protocol-fixture', {'kind': 'inert-tool-control'})
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def execute(self, host='debian'):
        def configure(recipe):
            recipe.clear()
            recipe.update(gpg_recipient_recipe(host))
            recipe['parameters']['input'] = self.expected
        self.case = self.fixture.case('E01', configure, host=host)
        self.case.artifact_sha256 = None
        identity = SimpleNamespace(host_id=host, system='Darwin' if host == 'macos' else 'Linux')
        context = {'inputs': self.inputs, 'state': {'installed': {'sha256': '3' * 64}}}

        def actions(case):
            gpg_recipients(case, self.inputs, identity, {}, self.payload)

        with patch('lurker_lab.suites.file_crypto.gpg_recipients.installed_candidate', side_effect=self.installed):
            result = self.case.run(lambda case: execute_child(case, actions, context=context), report_script_errors=True)
        self.assertEqual(self.payload.read_bytes(), b'Public E04 inert qualification control.\n' * 20)
        self.assertEqual(result['cleanup'], 'clean')
        claim = self.case.work / 'gpg-recipient-fixture.json'
        if claim.exists():
            self.assertFalse(Path(read_json(claim)['path']).exists())
        for path in self.case.result_root.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'PRIVATE-INERT-KEY-MATERIAL-291743', path.read_bytes())
        return result

    def test_executor_closes_both_agents_even_when_the_case_exits_without_cleanup(self):
        prepare = GnuPGRecipients.prepare

        def crash(fixture):
            prepare(fixture)
            os._exit(17)

        with patch.object(GnuPGRecipients, 'prepare', crash):
            result = self.execute()
        self.assertEqual(result['reason'], 'script-error')
        for name in ('alice', 'bob'):
            record = read_json(self.case.work / ('gpg-' + name + '-agent') / 'close.result.json')
            self.assertIs(record['clean'], True)

    def test_fingerprint_and_two_public_files_require_six_exact_restorations_and_agent_close(self):
        result = self.execute()
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])
        self.assertEqual(result['steps'][-1]['id'], 'cleanup-complete')

    def test_mac_recipe_checks_the_fingerprint_and_both_public_files(self):
        result = self.execute('macos')
        self.assertEqual(result['status'], 'PASS', result['steps'][-1]['id'])

    def test_wrong_listed_fingerprint_fails_before_encrypting(self):
        self.binary.write_text(self.binary.read_text().replace("print(fields[9]+'\\tInert", "print('0'*40+'\\tInert"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'listed-primary-fingerprint'))

    def test_an_unexpected_recipient_algorithm_fails_the_packet_check(self):
        self.gpg.write_text(self.gpg.read_text().replace('# WRONG_RECIPIENT_PROFILE', "prefix=prefix.replace(b'KeyID123\\x12',b'KeyID123\\x08')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'fingerprint-recipient-profile'))

    def test_an_unrequested_shared_credential_packet_cannot_pass_the_recipient_only_case(self):
        body = bytes([4, 9, 3, 10]) + b'Salt1234' + bytes([255])
        packet = bytes([0xc3, len(body)]) + body
        self.gpg.write_text(self.gpg.read_text().replace('# WRONG_RECIPIENT_PROFILE', 'prefix=' + repr(packet) + '+prefix'))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'fingerprint-recipient-profile'))

    def test_world_readable_ciphertext_fails_its_permission_assertion(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_MODE', "if args[0]=='encrypt':pathlib.Path(destination).chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'fingerprint-cipher-private'))

    def test_corrupt_bob_restoration_fails_its_own_byte_comparison(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_RESTORED',
                              "if args[0]=='decrypt' and pathlib.Path(os.environ['HOME']).name=='bob':pathlib.Path(destination).write_bytes(b'wrong')"))
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'public-files-bob-restored-byte-match'))

    def test_bypassing_the_selected_wrapper_fails_invocation_proof(self):
        code = self.binary.read_text().replace('# BYPASS_TOOL_WRAPPER', 'gpg=' + repr(str(self.gpg)))
        # Keep the intended keyring, but remove the wrapper's execution proof.
        code = code.replace("[gpg,", "[gpg,'--homedir',str(pathlib.Path(os.environ['HOME'])/'keyring'),")
        self.binary.write_text(code)
        result = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'gpg-invocations-confined'))
