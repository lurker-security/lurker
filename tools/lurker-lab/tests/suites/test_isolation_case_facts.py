import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_case import file_case_facts
from lurker_lab.suites.file_crypto.isolation_root import root_tree


class FileCaseFactControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.payload = self.root/'work/payload'
        self.payload.mkdir(parents=True)
        self.data = b'public-pinned-input'
        self.claim = {'lock': {'uid': os.getuid()}, 'specification': {'public_input': {'public': 'control'}}}
        self.write('input.pdf', self.data)
        self.write('restored.pdf', self.data)
        self.write('encrypted.age', b'private-control-ciphertext'*8)
        self.prepared = {'root': str(self.root)}
        module = 'lurker_lab.suites.file_crypto.isolation_case.'
        for name, options in (
            ('inspect_execution_root', {'side_effect': lambda *args: (self.prepared, root_tree(self.root))}),
            ('startup_query', {'return_value': lambda _: None}),
            ('public_input_bytes', {'return_value': self.data}),
            ('BITCOIN', {'new': {'sha256': hashlib.sha256(self.data).hexdigest()}})):
            patched = patch(module+name, **options)
            patched.start()
            self.addCleanup(patched.stop)
        patched = patch(module+'root_references', return_value={'processes': []})
        self.references = patched.start()
        self.addCleanup(patched.stop)

    def write(self, name, data):
        path = self.payload/name
        path.write_bytes(data)
        path.chmod(0o600)
        return path

    def facts(self):
        return file_case_facts(self.root, self.claim)

    def test_fixed_public_round_trip_produces_only_predefined_booleans(self):
        facts = self.facts()
        self.assertTrue(all(type(value) is bool and value for value in facts.values()))
        self.assertNotIn('private-control-ciphertext', json.dumps(facts))
        self.assertNotIn(hashlib.sha256((self.payload/'encrypted.age').read_bytes()).hexdigest(), json.dumps(facts))

    def test_forged_plaintext_digest_cannot_replace_the_direct_byte_comparison(self):
        self.write('restored.pdf', b'x'*len(self.data))
        tree = root_tree(self.root)
        next(record for record in tree if record['path'] == '/work/payload/restored.pdf')['sha256'] = hashlib.sha256(self.data).hexdigest()
        with patch('lurker_lab.suites.file_crypto.isolation_case.inspect_execution_root', return_value=(self.prepared, tree)):
            self.assertFalse(self.facts()['restored-byte-match'])

    def test_leftover_stage_and_unexpected_dependency_output_fail_their_own_facts(self):
        self.write('.lurker-file-control', b'leftover')
        self.write('missing.out', b'unexpected-output')
        facts = self.facts()
        self.assertFalse(facts['staging-absent'])
        self.assertFalse(facts['missing-output-absent'])
        self.assertTrue(facts['restored-byte-match'])

    def test_missing_or_public_cipher_and_restored_files_cannot_pass_private_facts(self):
        (self.payload/'encrypted.age').unlink()
        (self.payload/'restored.pdf').unlink()
        facts = self.facts()
        self.assertFalse(facts['cipher-private'])
        self.assertFalse(facts['restored-byte-match'])
        self.write('restored.pdf', self.data).chmod(0o644)
        self.write('encrypted.age', b'cipher'*20).chmod(0o644)
        facts = self.facts()
        self.assertFalse(facts['cipher-private'])
        self.assertFalse(facts['cipher-nonempty-and-distinct'])
        self.assertFalse(facts['restored-private'])

    def test_native_user_or_changed_tree_prevents_a_frozen_fact_receipt(self):
        self.references.return_value = {'processes': [123]}
        with self.assertRaisesRegex(ValueError, 'native users'):
            self.facts()
        self.references.return_value = {'processes': []}
        tree = root_tree(self.root)
        with patch('lurker_lab.suites.file_crypto.isolation_case.inspect_execution_root', side_effect=[(self.prepared, tree), (self.prepared, tree[:-1])]):
            with self.assertRaisesRegex(ValueError, 'changing private tree'):
                self.facts()
