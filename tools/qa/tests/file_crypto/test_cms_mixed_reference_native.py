"""Native mixed CMS references with four credentials and no product artifact."""

from collections import Counter
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.suites.file_crypto.cms_ber import decode
from lurker_lab.suites.file_crypto.cms_metadata import AES256_GCM, AES256_WRAP, ML_KEM_768, ML_KEM_1024, observe_envelope
from lurker_lab.suites.file_crypto.cms_reference import NativeCMS, run
from file_crypto import test_cms_kem_native as fixtures


@unittest.skipUnless(os.environ.get('LURKER_LAB_CMS_KEM_TOOLS'), 'native CMS KEM tools were not explicitly assigned')
class NativeCMSMixedReferenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.NativeCMSKEMMetadataTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.environment = patch.dict(os.environ)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        os.environ['OPENSSL_CONF'] = '/dev/null'
        for name in ('OPENSSL_MODULES', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH'):
            os.environ.pop(name, None)
        self.root = self.fixture.root
        self.library = {name: self.fixture.library[name] for name in ('path', 'sha256', 'version')}
        self.key, self.password = bytes(range(32)), b'Private-CMS-mixed-reference-password-83716492'
        atomic_bytes(self.root / 'raw.key', self.key)
        atomic_bytes(self.root / 'password', self.password + b'\n')
        certificates = [(self.root / (size + '.crt')).read_bytes() for size in ('768', '1024')]
        with NativeCMS(self.library['path'], self.library['sha256'], self.library['version']) as native:
            self.encoded = native.encrypt_envelope(self.fixture.payload, certificates=certificates, key=self.key, passphrase=self.password)
        atomic_bytes(self.root / 'envelope', self.encoded)

    def request(self, label, mode, credential, certificate=None):
        request = {'schema': 1, 'library': self.library, 'action': 'decrypt', 'mode': mode, 'credential': str(self.root / credential),
                   'input': str(self.root / 'envelope'), 'output': str(self.root / (label + '.restored')),
                   'observation': str(self.root / (label + '.json'))}
        if certificate is not None:
            request['certificate'] = str(self.root / certificate)
        path = self.root / (label + '-request.json')
        atomic_json(path, request)
        return path, request

    def test_one_envelope_has_four_recipient_types_and_four_independent_bound_restorations(self):
        profile = observe_envelope(self.encoded)
        self.assertTrue(profile['valid'], profile)
        self.assertEqual((profile['cipher'], profile['nonce_bytes'], profile['tag_bytes'], profile['encrypted_bytes']),
                         (AES256_GCM, 12, 16, len(self.fixture.payload)))
        self.assertEqual(Counter(item['kind'] for item in profile['recipients']), {'kem': 2, 'key': 1, 'password': 1})
        kem = sorted((item for item in profile['recipients'] if item['kind'] == 'kem'), key=lambda item: item['kem_algorithm'])
        self.assertEqual([item['kem_algorithm'] for item in kem], [ML_KEM_768, ML_KEM_1024])
        self.assertEqual([item['encapsulation_bytes'] for item in kem], [1088, 1568])
        key = next(item for item in profile['recipients'] if item['kind'] == 'key')
        password = next(item for item in profile['recipients'] if item['kind'] == 'password')
        self.assertEqual((key['wrap_algorithm'], key['wrapped_key_bytes']), (AES256_WRAP, 40))
        self.assertEqual((password['iterations'], password['prf']), (1400000, '1.2.840.113549.2.7'))
        for label, mode, credential, certificate in (('alice', 'recipient', '768.key', '768.crt'),
                ('bob', 'recipient', '1024.key', '1024.crt'), ('shared', 'key', 'raw.key', None),
                ('password', 'passphrase', 'password', None)):
            path, request = self.request(label, mode, credential, certificate)
            proof = run(path)
            self.assertEqual(proof, read_json(request['observation']))
            self.assertEqual(proof['mode'], mode)
            self.assertEqual(Path(request['output']).read_bytes(), self.fixture.payload)
            self.assertEqual(Path(request['output']).stat().st_mode & 0o077, 0)

    def test_wrong_passphrase_and_changed_tag_publish_no_output_or_observation(self):
        atomic_bytes(self.root / 'wrong-password', b'Private-CMS-wrong-password-control-47291836\n')
        path, request = self.request('wrong', 'passphrase', 'wrong-password')
        with self.assertRaises(ValueError):
            run(path)
        self.assertFalse(Path(request['output']).exists())
        self.assertFalse(Path(request['observation']).exists())
        tag = bytes(decode(self.encoded).children[1].children[0].children[3].value)
        offset = self.encoded.rfind(tag)
        self.assertGreater(offset, 0)
        atomic_bytes(self.root / 'envelope', self.encoded[:offset] + bytes([self.encoded[offset] ^ 1]) + self.encoded[offset + 1:])
        path, request = self.request('changed-tag', 'key', 'raw.key')
        with self.assertRaises(ValueError):
            run(path)
        self.assertFalse(Path(request['output']).exists())
        self.assertFalse(Path(request['observation']).exists())
