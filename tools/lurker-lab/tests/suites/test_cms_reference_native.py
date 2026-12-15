"""Opt-in upstream CMS API controls. No installed Lurker artifact is used."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.suites.file_crypto.cms_ber import decode
from lurker_lab.suites.file_crypto.cms_metadata import AES256_CBC, AES256_GCM, AES256_WRAP, observe_envelope
from lurker_lab.suites.file_crypto.cms_reference import NativeCMS, run


@unittest.skipUnless(os.environ.get('LURKER_LAB_CMS_TOOLS'), 'native CMS tools were not explicitly assigned')
class NativeCMSReferenceTests(unittest.TestCase):
    def setUp(self):
        self.tools = json.loads(Path(os.environ['LURKER_LAB_CMS_TOOLS']).read_text())
        self.library = {name: self.tools['library'][name] for name in ('path', 'sha256', 'version')}
        self.temporary = tempfile.TemporaryDirectory(prefix='ll-cms-reference-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_native_key_and_password_envelopes_match_structural_profiles_and_restore_exact_bytes(self):
        expected = b'Public CMS native reference control.\n' * 30
        for mode, secret in (('key', bytes(range(32))), ('passphrase', b'Private-CMS-native-password-control-43192786')):
            with NativeCMS(self.library['path'], self.library['sha256'], self.library['version']) as native:
                encrypted = native.encrypt(expected, mode, secret)
                profile = observe_envelope(encrypted)
                self.assertTrue(profile['valid'], profile)
                self.assertEqual((profile['cipher'], profile['nonce_bytes'], profile['tag_bytes']), (AES256_GCM, 12, 16))
                self.assertEqual(profile['encrypted_bytes'], len(expected))
                self.assertEqual(len(profile['recipients']), 1)
                recipient = profile['recipients'][0]
                self.assertEqual(recipient['kind'], 'key' if mode == 'key' else 'password')
                if mode == 'key':
                    self.assertEqual(recipient['wrap_algorithm'], AES256_WRAP)
                    self.assertEqual(recipient['wrapped_key_bytes'], 40)
                else:
                    self.assertEqual((recipient['iterations'], recipient['prf'], recipient['wrap_cipher']),
                                     (1400000, '1.2.840.113549.2.7', AES256_CBC))
                self.assertEqual(native.decrypt(encrypted, mode, secret), expected)
                with self.assertRaises(ValueError):
                    native.decrypt(encrypted, mode, bytes(32) if mode == 'key' else b'Private-CMS-wrong-password-control-67291843')
                mac = bytes(decode(encrypted).children[1].children[0].children[3].value)
                offset = encrypted.rfind(mac)
                self.assertGreater(offset, 0)
                changed = encrypted[:offset] + bytes([encrypted[offset] ^ 1]) + encrypted[offset + 1:]
                self.assertTrue(observe_envelope(changed)['valid'])
                with self.assertRaises(ValueError):
                    native.decrypt(changed, mode, secret)

    def test_reference_request_uses_private_files_and_does_not_publish_output_on_failed_authentication(self):
        secret = b'Private-CMS-request-password-control-38192647'
        credential, source = self.root / 'credential', self.root / 'input'
        atomic_bytes(credential, secret + b'\n')
        expected = b'Public CMS request control.\n' * 20
        atomic_bytes(source, expected)
        encrypted = self.root / 'encrypted'
        request = {'schema': 1, 'library': self.library, 'action': 'encrypt', 'mode': 'passphrase',
                   'credential': str(credential), 'input': str(source), 'output': str(encrypted),
                   'observation': str(self.root / 'encrypt-result.json')}
        request_path = self.root / 'request.json'
        atomic_json(request_path, request)
        observation = run(request_path)
        self.assertEqual(read_json(request['observation']), observation)
        self.assertNotIn(secret.decode(), json.dumps(observation))
        destination = self.root / 'restored'
        request.update(action='decrypt', input=str(encrypted), output=str(destination), observation=str(self.root / 'decrypt-result.json'))
        atomic_json(request_path, request)
        run(request_path)
        self.assertEqual(destination.read_bytes(), expected)
        atomic_bytes(credential, b'Private-CMS-wrong-request-password-18493762\n')
        request.update(output=str(self.root / 'wrong-output'), observation=str(self.root / 'wrong-result.json'))
        atomic_json(request_path, request)
        with self.assertRaises(ValueError):
            run(request_path)
        self.assertFalse(Path(request['output']).exists())
        self.assertFalse(Path(request['observation']).exists())
