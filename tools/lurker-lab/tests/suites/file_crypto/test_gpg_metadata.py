import io
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.gpg_metadata import PREFIX_LIMIT, observe_symmetric_prefix, symmetric_profile, symmetric_key_fields


def packet(tag, body, encoding='new'):
    if encoding == 'new':
        return bytes([0xc0 | tag, len(body)]) + body
    size = {'old-one': 1, 'old-two': 2, 'old-four': 4, 'new-five': 4}[encoding]
    prefix = bytes([0xc0 | tag, 255]) if encoding == 'new-five' else bytes([0x80 | (tag << 2) | {1: 0, 2: 1, 4: 2}[size]])
    return prefix + len(body).to_bytes(size, 'big') + body


SKESK = bytes([4, 9, 3, 10]) + b'Salt1234' + bytes([255])
ENCRYPTED = bytes([0xd2, 233, 1])  # Partial 512-byte encrypted packet, version1 prefix.


class GnuPGMetadataTests(unittest.TestCase):
    def test_shared_skesk_decoder_exposes_only_bounded_profile_fields(self):
        value = symmetric_key_fields(SKESK + b'PRIVATE-WRAPPED-SESSION-KEY')
        self.assertEqual(value, {'skesk_version': 4, 'cipher': 9, 's2k_type': 3, 'hash': 10,
                                 'count': 65011712, 'wrapped_session_key_bytes': 27})
        self.assertNotIn('Salt1234', str(value))
        self.assertNotIn('PRIVATE-WRAPPED', str(value))
        for body in (b'', b'\x04\x09\x03', bytes(PREFIX_LIMIT + 1), 'private-text'):
            with self.assertRaises(ValueError):
                symmetric_key_fields(body)

    def test_pinned_aes256_sha512_iterated_salted_count_is_observed(self):
        value = observe_symmetric_prefix(io.BytesIO(packet(3, SKESK) + ENCRYPTED))
        self.assertEqual(value, {'schema': 1, 'valid': True, 'skesk_version': 4, 'cipher': 9, 's2k_type': 3, 'hash': 10,
                                 'count': 65011712, 'wrapped_session_key_bytes': 0, 'encrypted_data_tag': 18, 'encrypted_data_version': 1})
        self.assertNotIn('Salt1234', str(value))

    def test_native_v5_authenticated_session_key_and_payload_fields_are_observed(self):
        body = bytes([5, 9, 2]) + SKESK[2:] + bytes(15) + bytes(48)
        result = observe_symmetric_prefix(io.BytesIO(packet(3, body) + bytes([0xd4, 233, 1, 9, 2, 16])))
        self.assertTrue(result['valid'])
        self.assertEqual((result['skesk_version'], result['cipher'], result['skesk_aead']), (5, 9, 2))
        self.assertEqual((result['hash'], result['count'], result['wrapped_session_key_bytes']), (10, 65011712, 48))
        self.assertEqual((result['encrypted_data_tag'], result['encrypted_data_cipher'], result['encrypted_data_aead']), (20, 9, 2))
        for bad in (body[:20], bytes([5, 9, 9]) + body[3:]):
            with self.assertRaises(ValueError):
                symmetric_key_fields(bad)
        self.assertFalse(observe_symmetric_prefix(io.BytesIO(packet(3, body) + ENCRYPTED))['valid'])

    def test_all_definite_legacy_headers_and_new_five_octet_lengths_are_supported(self):
        for encoding in ('old-one', 'old-two', 'old-four', 'new-five'):
            with self.subTest(encoding=encoding):
                self.assertTrue(observe_symmetric_prefix(io.BytesIO(packet(3, SKESK, encoding) + ENCRYPTED))['valid'])

    def test_new_two_octet_length_and_optional_wrapped_key_are_bounded(self):
        body = SKESK + bytes(200 - len(SKESK))
        value = observe_symmetric_prefix(io.BytesIO(bytes([0xc3, 192, 8]) + body + ENCRYPTED))
        self.assertTrue(value['valid'])
        self.assertEqual(value['wrapped_session_key_bytes'], 187)

    def test_wrong_cipher_hash_and_s2k_count_are_observed_without_replacing_them_with_expected_values(self):
        for index, replacement, field, expected in ((1, 7, 'cipher', 7), (3, 2, 'hash', 2), (12, 0, 'count', 1024)):
            changed = bytearray(SKESK)
            changed[index] = replacement
            value = observe_symmetric_prefix(io.BytesIO(packet(3, changed) + ENCRYPTED))
            self.assertTrue(value['valid'])
            self.assertEqual(value[field], expected)

    def test_simple_and_salted_s2k_are_distinct_from_iterated_s2k(self):
        for specifier in (bytes([0, 10]), bytes([1, 10]) + b'Salt1234'):
            value = observe_symmetric_prefix(io.BytesIO(packet(3, bytes([4, 9]) + specifier) + ENCRYPTED))
            self.assertTrue(value['valid'])
            self.assertIsNone(value['count'])
            self.assertNotEqual(value['s2k_type'], 3)

    def test_v6_profile_records_the_same_crypto_fields_and_validates_its_field_count(self):
        body = bytes([6, 26, 9, 3, 11]) + SKESK[2:] + bytes(12) + bytes(48)
        prefix = packet(3, body) + bytes([0xd2, 233, 2, 9, 3, 0])
        value = observe_symmetric_prefix(io.BytesIO(prefix))
        self.assertTrue(value['valid'])
        self.assertEqual((value['skesk_version'], value['cipher'], value['count']), (6, 9, 65011712))
        self.assertEqual((value['encrypted_data_cipher'], value['encrypted_data_aead']), (9, 3))
        malformed = bytearray(body)
        malformed[1] = 25
        self.assertFalse(observe_symmetric_prefix(io.BytesIO(packet(3, malformed) + bytes([0xd2, 233, 2])))['valid'])

    def test_v6_payload_cipher_is_observed_independently_from_the_session_key_cipher(self):
        body = bytes([6, 26, 9, 3, 11]) + SKESK[2:] + bytes(12) + bytes(48)
        value = observe_symmetric_prefix(io.BytesIO(packet(3, body) + bytes([0xd2, 233, 2, 7, 3, 0])))
        self.assertTrue(value['valid'])
        self.assertEqual((value['cipher'], value['encrypted_data_cipher']), (9, 7))

    def test_mixed_packet_versions_or_unprotected_data_are_rejected(self):
        for data in (packet(3, SKESK) + bytes([0xd2, 233, 2]), packet(3, SKESK) + packet(9, b'\x01'),
                     packet(1, SKESK) + ENCRYPTED, packet(3, SKESK) + bytes([0xd2, 224, 1])):
            self.assertFalse(observe_symmetric_prefix(io.BytesIO(data))['valid'])

    def test_oversized_partial_or_truncated_session_key_packets_are_rejected(self):
        for data in (bytes([0xc3, 255]) + (PREFIX_LIMIT + 1).to_bytes(4, 'big'), bytes([0xc3, 233]),
                     bytes([0x8f]), packet(3, SKESK[:-1]) + ENCRYPTED, packet(3, SKESK)[:-1], b''):
            self.assertFalse(observe_symmetric_prefix(io.BytesIO(data))['valid'])

    def test_observer_reads_no_encrypted_payload_or_secret_packet_contents_into_evidence(self):
        data = packet(3, SKESK) + ENCRYPTED
        stream = io.BytesIO(data + b'Private-payload-fixture')
        value = observe_symmetric_prefix(stream)
        self.assertTrue(value['valid'])
        self.assertEqual(stream.tell(), len(data))
        self.assertFalse(observe_symmetric_prefix(io.BytesIO(b'Private-payload-fixture'))['valid'])

    def test_symlinks_and_fifos_are_refused_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, link, fifo = root / 'original', root / 'link', root / 'fifo'
            original.write_bytes(packet(3, SKESK) + ENCRYPTED)
            link.symlink_to(original)
            os.mkfifo(fifo, mode=0o600)
            self.assertTrue(symmetric_profile(original)['valid'])
            for path in (link, fifo):
                self.assertEqual(symmetric_profile(path), {'schema': 1, 'valid': False, 'problem': 'openpgp-output-unavailable'})
