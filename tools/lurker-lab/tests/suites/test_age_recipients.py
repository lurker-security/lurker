from dataclasses import replace
from pathlib import Path
import platform
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.age_recipients import age_recipients
from lurker_lab.suites.file_catalog import CLASSICAL_DIAGNOSTIC, age_recipient_recipe
from lurker_lab.suites.terminal import retained_guardians
import test_workspace as fixtures


PRIVATE_PREFIX = 'AGE-SECRET-KEY-PRIVATE-FIXTURE-463875219-'
KEYGEN = r'''import hashlib,os,pathlib,sys
args=sys.argv[1:]
destination=pathlib.Path(args[args.index('-o')+1])
if '-y' in args:
 private=pathlib.Path(args[-1]).read_bytes()
 prefix=b'age1pq1' if b'-pq-' in private else b'age1'
 data=prefix+hashlib.sha256(private).hexdigest().encode()+b'\n'
else:
 kind='-classical-' if '-pq=false' in args else '-pq-'
 data=(PRIVATE_PREFIX+kind+destination.stem+'\n').encode()
 # DUPLICATE_IDENTITY
print(data.hex())
with os.fdopen(os.open(destination,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as output:output.write(data)
'''.replace('PRIVATE_PREFIX', repr(PRIVATE_PREFIX))

PROTOCOL = r'''import base64,hashlib,os,pathlib,sys
args=sys.argv[1:]
def encoded(data):return base64.b64encode(data).rstrip(b'=')
def public_key(path):
 value=path.read_bytes().strip()
 if value.startswith(b'age1pq1'):return bytes.fromhex(value[7:].decode())
 return None
if args[0]=='encrypt':
 source,destination=map(pathlib.Path,args[-2:])
 recipients=[public_key(pathlib.Path(args[i+1])) for i,value in enumerate(args) if value=='--public-key']
 if None in recipients:
  # LEAVE_REJECTED
  print(CLASSICAL_DIAGNOSTIC)
  raise SystemExit(7)
 data=b'age-encryption.org/v1\n'
 for recipient in recipients:
  data+=b'-> mlkem768x25519 '+encoded(recipient*35)+b'\n'+encoded(bytes(32))+b'\n'
 # WRONG_PROFILE
 data+=b'--- '+encoded(bytes(32))+b'\n'+source.read_bytes()[::-1]
 # MUTATE_SOURCE
else:
 if args[0]=='-d':
  key=pathlib.Path(args[args.index('-i')+1]);destination=pathlib.Path(args[args.index('-o')+1]);source=pathlib.Path(args[-1])
 else:
  key=pathlib.Path(args[args.index('--private-key')+1]);source,destination=map(pathlib.Path,args[-2:])
 private=key.read_bytes();print(private.hex())
 wrapped=encoded(hashlib.sha256(private).digest()*35)
 cipher=source.read_bytes()
 if b'-> mlkem768x25519 '+wrapped+b'\n' not in cipher:raise SystemExit(8)
 data=cipher.split(b'--- ',1)[1].split(b'\n',1)[1][::-1]
 # WRONG_BOB
with os.fdopen(os.open(destination,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as output:output.write(data)
# WRONG_MODE
'''.replace('CLASSICAL_DIAGNOSTIC', repr(CLASSICAL_DIAGNOSTIC))


class AgeRecipientCaseTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binary = self.fixture.executable('lurker', PROTOCOL)
        self.age = self.fixture.executable('age-fixture', PROTOCOL)
        self.keygen = self.fixture.executable('keygen-fixture', KEYGEN)
        self.payload = self.fixture.root / 'public.pdf'
        self.payload.write_bytes(b'Public recipient protocol control.\n' * 20)
        self.expected = {'name': 'public.pdf', 'url': 'https://invalid.example/public.pdf',
                         'bytes': self.payload.stat().st_size, 'sha256': sha256_file(self.payload)}
        self.archive = self.fixture.root / 'tools.zip'
        packaged = package_tools(self.archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable,
                              'age': str(self.age), 'age-keygen': str(self.keygen)},
                              tools_archive=self.archive, tools_sha256=packaged['sha256'])

    def installed(self, case, state):
        case.artifact_sha256 = '3' * 64
        case.add_evidence('installed-protocol-fixture', {'kind': 'native-tool-control'})
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def execute(self, host='debian', happy_override=None):
        def configure(recipe):
            recipe.clear()
            recipe.update(age_recipient_recipe(host))
            recipe['parameters']['input'] = self.expected
            if happy_override is not None:
                recipe['parameters']['happy_only'] = happy_override
        self.case = self.fixture.case('E01', configure, host=host)
        system = 'Darwin' if host == 'macos' else platform.system()
        with patch('lurker_lab.suites.age_recipients.installed_candidate', side_effect=self.installed), \
             patch.object(self.case, 'private_operation', wraps=self.case.private_operation) as operations:
            result = self.case.run(lambda item: age_recipients(item, self.inputs, SimpleNamespace(system=system), {}, self.payload))
        for root in (self.case.work, self.case.result_root):
            for path in root.rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    self.assertNotIn(PRIVATE_PREFIX.encode(), data, str(path))
                    self.assertNotIn(PRIVATE_PREFIX.encode().hex().encode(), data, str(path))
        self.assertFalse(list((self.case.work / 'payload').iterdir()))
        return result, operations.call_args_list

    def test_two_distinct_recipients_restore_using_one_identity_at_a_time_in_both_implementations(self):
        result, operations = self.execute()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        calls = {item.args[0]: item.args[1] for item in operations}
        for name in ('alice', 'bob'):
            for label, option in ((name + '-decrypt', '--private-key'), (name + '-reference', '-i')):
                argv = calls[label]
                self.assertEqual(argv.count(option), 1)
                self.assertTrue(argv[argv.index(option) + 1].endswith(name + '.identity'))
        self.assertEqual(result['steps'][-1]['id'], 'cleanup-complete')

    def test_mac_uses_only_happy_commands_and_never_generates_the_classical_fixture(self):
        result, operations = self.execute(host='macos')
        self.assertEqual(result['status'], 'PASS')
        self.assertFalse(any(call.args[0].startswith('classical-') for call in operations))

    def test_mac_refuses_a_recipe_that_could_run_negative_cases(self):
        with patch('lurker_lab.suites.age_recipients.installed_candidate', side_effect=AssertionError('must refuse first')):
            with self.assertRaisesRegex(ValueError, 'happy-only'):
                self.execute(host='macos', happy_override=False)

    def test_duplicate_keys_do_not_prove_two_independent_recipients(self):
        self.keygen.write_text(self.keygen.read_text().replace('# DUPLICATE_IDENTITY', "data=data.replace(b'bob',b'alice')"))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'recipients-distinct'))

    def test_native_fixture_failure_blocks_only_this_case_and_cleans_its_private_files(self):
        self.keygen.write_text(self.keygen.read_text().replace('args=sys.argv[1:]', 'raise SystemExit(9)\nargs=sys.argv[1:]'))
        result, calls = self.execute()
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'setup', 'clean'))
        self.assertEqual([item['id'] for item in result['steps']], ['installed-artifact-match', 'pinned-input-match'])
        self.assertEqual([call.args[0] for call in calls], ['alice-keygen'])

    def test_timed_out_fixture_retains_keys_and_original_ownership_until_natural_exit(self):
        self.keygen.write_text(self.keygen.read_text() + '\nimport time;time.sleep(1.7)\n')

        def configure(recipe):
            recipe.clear()
            recipe.update(age_recipient_recipe('debian'))
            recipe['parameters']['input'] = self.expected
            recipe['timeout_seconds'] = 1

        case = self.fixture.case('E01', configure)
        with patch('lurker_lab.suites.age_recipients.installed_candidate', side_effect=self.installed):
            result = case.run(lambda item: age_recipients(item, self.inputs, SimpleNamespace(system=platform.system()), {}, self.payload))
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'timeout', 'unknown'))
        self.assertEqual(result['steps'][-1]['id'], 'recipient-fixtures-ready')
        key = case.work / 'payload/alice.identity'
        self.assertTrue(key.is_file())
        self.assertTrue(case.retained)
        root = case.work / 'alice-keygen'
        frozen = (root / 'result.json').read_bytes()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if (root / 'eventual.json').is_file() and not retained_guardians():
                break
            time.sleep(0.02)
        self.assertEqual(read_json(root / 'eventual.json')['exit'], 0)
        self.assertEqual((root / 'result.json').read_bytes(), frozen)
        self.assertTrue(key.is_file())

    def test_wrong_bytes_from_only_bob_are_detected(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_BOB', "if key.stem=='bob':data=b'wrong bytes'"))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'bob-restored-byte-match'))

    def test_reference_decryption_cannot_silently_return_wrong_bytes(self):
        self.age.write_text(self.age.read_text().replace('# WRONG_BOB', "if key.stem=='alice':data=b'wrong reference bytes'"))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'alice-reference-byte-match'))

    def test_world_readable_product_output_is_a_failure(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_MODE', "if args[0]=='decrypt':destination.chmod(0o644)"))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'alice-restored-private'))

    def test_classical_refusal_requires_no_partial_output(self):
        self.binary.write_text(self.binary.read_text().replace('# LEAVE_REJECTED', "destination.write_bytes(b'partial fixture')"))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'classical-output-absent'))

    def test_nonzero_refusal_with_an_unrelated_error_does_not_pass(self):
        self.binary.write_text(self.binary.read_text().replace(CLASSICAL_DIAGNOSTIC, 'unrelated native error'))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'classical-diagnostic'))

    def test_private_staging_after_refusal_is_detected_then_cleaned(self):
        self.binary.write_text(self.binary.read_text().replace('# LEAVE_REJECTED', "(destination.parent/'.lurker-file-leaked').write_bytes(b'partial')"))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'private-staging-absent'))

    def test_wrong_recipient_type_is_detected_before_any_decryption(self):
        self.binary.write_text(self.binary.read_text().replace('# WRONG_PROFILE', "data=data.replace(b'mlkem768x25519',b'X25519')"))
        result, calls = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'hybrid-recipient-profile'))
        self.assertFalse(any(call.args[0].endswith('-decrypt') for call in calls))

    def test_source_changes_are_detected_even_after_successful_round_trips(self):
        self.binary.write_text(self.binary.read_text().replace('# MUTATE_SOURCE', "source.write_bytes(source.read_bytes()+b'changed')"))
        result, _ = self.execute()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'source-unchanged'))
