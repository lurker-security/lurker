import io
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.gpg_recipient_metadata import LIMIT, observe_recipient_prefix, recipient_profile


def packet(tag, body):
    return bytes([0xc0 | tag, len(body)]) + body


def pkesk(version=3, algorithm=8):
    return packet(1, bytes([version]) + b'KeyID123' + bytes([algorithm]) + b'wrapped-key-control')


class GnuPGRecipientMetadataTests(unittest.TestCase):
    def profile(self, value):
        return observe_recipient_prefix(io.BytesIO(value))

    def test_recipient_count_pq_algorithm_and_encrypted_profile_are_observed_without_key_bytes(self):
        result = self.profile(pkesk() * 2 + packet(18, b'\x01encrypted-payload'))
        self.assertTrue(result['valid'] and result['all_post_quantum'])
        self.assertEqual(result['recipients'], [{'version': 3, 'algorithm': 8}] * 2)
        self.assertIsNone(result['encrypted_data_cipher'])
        self.assertNotIn('wrapped-key-control', str(result))
        self.assertNotIn('KeyID123', str(result))

    def test_v6_recipient_and_both_authenticated_data_headers_are_supported(self):
        recipient = packet(1, bytes([6, 33, 6]) + b'f' * 32 + bytes([36]) + b'wrapped-session-key')
        result = self.profile(recipient + packet(18, bytes([2, 9, 2, 16]) + b'data'))
        self.assertTrue(result['valid'] and result['all_post_quantum'])
        self.assertEqual(result['encrypted_data_cipher'], 9)
        result = self.profile(pkesk() + packet(20, bytes([1, 9, 2, 16]) + b'data'))
        self.assertTrue(result['valid'])
        self.assertEqual(result['encrypted_data_aead'], 2)

    def test_classical_recipients_remain_visible_to_the_recipe_assertion(self):
        result = self.profile(pkesk(algorithm=18) + packet(18, b'\x01data'))
        self.assertTrue(result['valid'])
        self.assertFalse(result['all_post_quantum'])

    def test_missing_truncated_oversized_or_excess_recipient_prefixes_are_refused(self):
        for value in (b'', pkesk()[:-1], pkesk() * 9, packet(3, b'credential'),
                      pkesk(version=4), pkesk() + packet(9, b'\x01data'),
                      b'\xc1\xff' + (LIMIT + 1).to_bytes(4, 'big'),
                      packet(1, bytes([6, 32, 6]) + b'f' * 32 + b'\x24key')):
            self.assertFalse(self.profile(value)['valid'])

    def test_nonregular_output_does_not_block_the_observer(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'output'
            os.mkfifo(path, mode=0o600)
            self.assertFalse(recipient_profile(path)['valid'])
