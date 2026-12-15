import json
import struct
import unittest
from unittest.mock import Mock

from lurker_lab.suites.directories.cryfs_envelope import EXPECTED_FIELDS, INNER_HEADER, authenticated_create_profile
from lurker_lab.suites.directories.directory_profile import CRYFS_MAGIC


def padded(value, length):
    return struct.pack('<I', len(value)) + value.ljust(length - 4, b'\0')


class CryFSEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.salt = b'S' * 32
        self.outer, self.inner = b'O' * 1056, b'I' * 932
        self.envelope = CRYFS_MAGIC + struct.pack('<QQII', 48, 1048576, 4, 8) + self.salt + self.outer
        self.fields = {'cipher': 'aes-256-gcm', 'version': '0.10', 'blocksizeBytes': '16384', 'key': 'test-only-field'}
        self.crypto = Mock()
        self.crypto.derive.return_value = b'X' * 32 + b'Y' * 32

    def profile(self, outer=None, fields=None):
        ciphertext = INNER_HEADER + self.inner if outer is None else outer
        settings = self.fields if fields is None else fields
        self.crypto.decrypt.side_effect = [padded(ciphertext, 1024), padded(json.dumps({'cryfs': settings}).encode(), 900)]
        return authenticated_create_profile(self.envelope, b'fixture-passphrase', self.crypto)

    def test_both_authenticated_layers_use_their_own_key_and_only_report_public_fields(self):
        result = self.profile()
        self.crypto.derive.assert_called_once_with(b'fixture-passphrase', self.salt, 1048576, 4, 8)
        self.assertEqual([call.args for call in self.crypto.decrypt.call_args_list],
                         [(b'X' * 32, self.outer), (b'Y' * 32, self.inner)])
        self.assertEqual({name: result[name] for name in EXPECTED_FIELDS}, EXPECTED_FIELDS)
        self.assertNotIn('test-only-field', repr(result))

    def test_unsupported_outer_parameters_refuse_before_any_native_crypto(self):
        with self.assertRaisesRegex(ValueError, 'stable scrypt envelope'):
            authenticated_create_profile(self.envelope[:-1], b'fixture-passphrase', self.crypto)
        self.crypto.derive.assert_not_called()

    def test_inner_cipher_and_authentication_are_required(self):
        with self.assertRaisesRegex(ValueError, 'inner format or cipher'):
            self.profile(INNER_HEADER.replace(b'aes-256-gcm', b'aes-128-gcm') + self.inner)
        self.crypto.decrypt.side_effect = [padded(INNER_HEADER + self.inner, 1024), ValueError('authentication failed')]
        with self.assertRaisesRegex(ValueError, 'authentication failed'):
            authenticated_create_profile(self.envelope, b'fixture-passphrase', self.crypto)

    def test_unexpected_private_metadata_fields_report_no_secret_content(self):
        with self.assertRaisesRegex(ValueError, '^CryFS metadata fields are invalid$'):
            self.profile(fields=self.fields | {'blocksizeBytes': 'test-only-field'})
        with self.assertRaisesRegex(ValueError, '^CryFS metadata differs from the required create profile$'):
            self.profile(fields=self.fields | {'version': '0.9'})
