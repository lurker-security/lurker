"""Opt-in private recipient reference controls through the real native CMS API."""

import os
from pathlib import Path
import unittest

from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.suites.file_crypto.cms_ber import decode
from lurker_lab.suites.file_crypto.cms_reference import run
from file_crypto import test_cms_kem_native as fixtures


@unittest.skipUnless(os.environ.get('LURKER_LAB_CMS_KEM_TOOLS'), 'native CMS KEM tools were not explicitly assigned')
class NativeCMSRecipientReferenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.NativeCMSKEMMetadataTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.fixture.native('encrypt', ['cms', '-encrypt', '-binary', '-aes-256-gcm', '-in', 'input', '-out', 'envelope',
                                        '-outform', 'DER', '768.crt', '1024.crt'])

    def request(self, name, key, certificate):
        request = {'schema': 1, 'library': {name: self.fixture.library[name] for name in ('path', 'sha256', 'version')},
                   'action': 'decrypt', 'mode': 'recipient', 'credential': str(self.root / key), 'certificate': str(self.root / certificate),
                   'input': str(self.root / 'envelope'), 'output': str(self.root / (name + '.restored')),
                   'observation': str(self.root / (name + '.json'))}
        path = self.root / (name + '-request.json')
        atomic_json(path, request)
        return path, request

    def test_each_kem_private_key_restores_the_exact_payload_and_bound_observation(self):
        for size in ('768', '1024'):
            path, request = self.request(size, size + '.key', size + '.crt')
            observation = run(path)
            self.assertEqual(observation, read_json(request['observation']))
            self.assertEqual((observation['mode'], observation['output_bytes']), ('recipient', len(self.fixture.payload)))
            self.assertEqual(Path(request['output']).read_bytes(), self.fixture.payload)
            self.assertEqual(Path(request['output']).stat().st_mode & 0o077, 0)

    def test_mismatched_key_and_changed_tag_cannot_publish_reference_plaintext(self):
        path, request = self.request('wrong-key', '1024.key', '768.crt')
        with self.assertRaises(ValueError):
            run(path)
        self.assertFalse(Path(request['output']).exists())
        self.assertFalse(Path(request['observation']).exists())
        cipher = self.root / 'envelope'
        encoded = cipher.read_bytes()
        tag = bytes(decode(encoded).children[1].children[0].children[3].value)
        offset = encoded.rfind(tag)
        self.assertGreater(offset, 0)
        atomic_bytes(cipher, encoded[:offset] + bytes([encoded[offset] ^ 1]) + encoded[offset + 1:])
        path, request = self.request('wrong-tag', '768.key', '768.crt')
        with self.assertRaises(ValueError):
            run(path)
        self.assertFalse(Path(request['output']).exists())
        self.assertFalse(Path(request['observation']).exists())

    def test_encrypted_private_key_fails_without_a_password_prompt_or_output(self):
        for index, password in enumerate((b'Private-CMS-encrypted-key-control-93274816\n', b'\n')):
            with self.subTest(empty_password=index == 1):
                atomic_bytes(self.root / 'key-password', password)
                self.fixture.native('encrypted-key', ['pkey', '-in', '768.key', '-aes-256-cbc', '-passout',
                                                     'file:' + str(self.root / 'key-password'), '-out', 'encrypted.key'])
                path, request = self.request('encrypted-key-' + str(index), 'encrypted.key', '768.crt')
                with self.assertRaises(ValueError):
                    run(path)
                self.assertFalse(Path(request['output']).exists())
                self.assertFalse(Path(request['observation']).exists())
