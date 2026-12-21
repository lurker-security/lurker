import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from lurker_lab.common.records import atomic_bytes, atomic_json, sha256_file
from lurker_lab.suites.file_crypto.cms_reference import NativeCMS, private_bytes, run


class CMSReferenceInputTests(unittest.TestCase):
    def test_only_rsa_certificates_select_oaep_with_sha256(self):
        reference = Mock(required=NativeCMS.required)
        reference.key_type.return_value = 1
        reference.key_option.return_value = 1
        NativeCMS.add_recipient(reference, 12, 13)
        reference.add_certificate.assert_called_once_with(12, 13, 0x40000)
        context = reference.key_context.return_value
        self.assertEqual(reference.key_option.call_args_list,
                         [call(context, b'rsa_padding_mode', b'oaep'), call(context, b'rsa_oaep_md', b'sha256')])
        reference.reset_mock()
        reference.key_type.return_value = 0
        NativeCMS.add_recipient(reference, 12, 14)
        reference.add_certificate.assert_called_once_with(12, 14, 0)
        reference.key_option.assert_not_called()

    def test_reject_failed_rsa_option_selection(self):
        reference = Mock(required=NativeCMS.required)
        reference.key_type.return_value = 1
        reference.key_option.side_effect = [1, -2]
        with self.assertRaisesRegex(ValueError, 'RSA-OAEP'):
            NativeCMS.add_recipient(reference, 12, 13)

    def test_changed_library_is_refused_before_loading_any_native_code(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'not-a-library'
            path.write_bytes(b'inert native library selection control')
            with patch('lurker_lab.suites.file_crypto.cms_reference.c.CDLL', side_effect=AssertionError('must not load changed bytes')):
                with self.assertRaisesRegex(ValueError, 'frozen input'):
                    NativeCMS(path, '0' * 64, '3.5.4')

    def test_only_bounded_private_regular_inputs_can_supply_reference_credentials(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'credential'
            path.write_bytes(bytes(range(32)))
            path.chmod(0o600)
            self.assertEqual(private_bytes(path, 32), bytes(range(32)))
            with self.assertRaises(ValueError):
                private_bytes(path, 31)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                private_bytes(path, 32)
            path.unlink()
            os.mkfifo(path, mode=0o600)
            with self.assertRaises(ValueError):
                private_bytes(path, 32)

    def test_a_matching_file_digest_cannot_replace_the_expected_native_version(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'inert-library'
            path.write_bytes(b'native version selection control')
            library = SimpleNamespace(OpenSSL_version=Mock(return_value=b'OpenSSL 3.5.4 30 Sep 2025'))
            with patch('lurker_lab.suites.file_crypto.cms_reference.c.CDLL', return_value=library):
                with self.assertRaisesRegex(ValueError, 'version differs'):
                    NativeCMS(path, sha256_file(path), '3.6.0')

    def test_a_request_changed_during_crypto_cannot_publish_output_or_an_observation(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source, credential, library = (root / part for part in ('input', 'credential', 'library'))
            atomic_bytes(source, b'public CMS request mutation control')
            atomic_bytes(credential, b'Private-CMS-request-mutation-49261738\n')
            atomic_bytes(library, b'inert-library')
            request = {'schema': 1, 'library': {'path': str(library), 'sha256': sha256_file(library), 'version': '3.5.4'},
                       'action': 'encrypt', 'mode': 'passphrase', 'credential': str(credential), 'input': str(source),
                       'output': str(root / 'output'), 'observation': str(root / 'observation')}
            path = root / 'request.json'
            atomic_json(path, request)
            def mutate(*_):
                atomic_json(path, request | {'mode': 'key'})
                return b'inert-encrypted-output'
            native = Mock(identity=request['library'], encrypt=Mock(side_effect=mutate))
            context = Mock()
            context.__enter__ = Mock(return_value=native)
            context.__exit__ = Mock(return_value=False)
            with patch.dict(os.environ), patch('lurker_lab.suites.file_crypto.cms_reference.NativeCMS', return_value=context):
                with self.assertRaisesRegex(ValueError, 'inputs changed'):
                    run(path)
            self.assertFalse(Path(request['output']).exists())
            self.assertFalse(Path(request['observation']).exists())

    def test_wrong_reference_key_sizes_and_unbounded_payloads_are_refused(self):
        for data, mode, secret in ((b'input', 'key', bytes(31)), (b'input', 'key', bytes(33)),
                                   (b'input', 'passphrase', b'short'), (b'', 'key', bytes(32)),
                                   (b'input', 'unknown', bytes(32))):
            with self.assertRaises(ValueError):
                NativeCMS.validate(data, mode, secret)

    def test_envelope_inputs_require_bounded_payloads_and_one_to_eight_valid_credentials(self):
        for data, certificates, key, password in ((b'input', (), None, None), (b'', (), bytes(32), None),
                (b'input', b'not-a-certificate-list', bytes(32), None), (b'input', [b''], None, None),
                (b'input', [b'certificate'] * 8, bytes(32), None), (b'input', (), bytes(31), None),
                (b'input', (), None, b'short')):
            with self.assertRaises(ValueError):
                NativeCMS.validate_envelope(data, certificates, key, password)
        NativeCMS.validate_envelope(b'input', [b'certificate-a', b'certificate-b'], bytes(32), b'private-valid-control-password')

    def test_recipient_request_keeps_key_and_certificate_private_and_uses_the_exact_reference_method(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            paths = {part: root / part for part in ('input', 'key', 'certificate', 'library')}
            for part, path in paths.items():
                atomic_bytes(path, ('private-inert-' + part).encode())
            request = {'schema': 1, 'library': {'path': str(paths['library']), 'sha256': sha256_file(paths['library']), 'version': '3.6.0'},
                       'action': 'decrypt', 'mode': 'recipient', 'credential': str(paths['key']), 'certificate': str(paths['certificate']),
                       'input': str(paths['input']), 'output': str(root / 'output'), 'observation': str(root / 'observation')}
            path = root / 'request.json'
            atomic_json(path, request)
            native = Mock(identity=request['library'], decrypt_recipient=Mock(return_value=b'public restored fixture'))
            context = Mock()
            context.__enter__ = Mock(return_value=native)
            context.__exit__ = Mock(return_value=False)
            with patch.dict(os.environ), patch('lurker_lab.suites.file_crypto.cms_reference.NativeCMS', return_value=context):
                observation = run(path)
            native.decrypt_recipient.assert_called_once_with(b'private-inert-input', b'private-inert-key', b'private-inert-certificate')
            self.assertEqual(observation['mode'], 'recipient')
            self.assertEqual(Path(request['output']).read_bytes(), b'public restored fixture')
            self.assertNotIn('private-inert-', str(observation))
            for malformed in (request | {'action': 'encrypt'}, {key: value for key, value in request.items() if key != 'certificate'},
                              request | {'mode': 'key'}):
                atomic_json(path, malformed)
                with self.assertRaises(ValueError):
                    run(path)
