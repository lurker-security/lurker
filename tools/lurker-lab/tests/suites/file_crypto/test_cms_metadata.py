import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.cms_metadata import AES256_CBC, AES256_GCM, AES256_WRAP, AUTH_ENVELOPE, DATA, PBKDF2, PWRI_KEK, envelope_profile, observe_envelope


def tlv(tag, body):
    length = bytes([len(body)]) if len(body) < 128 else b'\x82' + len(body).to_bytes(2, 'big')
    return bytes([tag]) + length + body


def object_id(value):
    parts = list(map(int, value.split('.')))
    data = bytearray()
    for number in [parts[0] * 40 + parts[1], *parts[2:]]:
        digits = [number & 127]
        while number := number >> 7:
            digits.insert(0, 128 | (number & 127))
        data.extend(digits)
    return tlv(6, bytes(data))


def algorithm(value, params=b'', tag=48):
    return tlv(tag, object_id(value) + params)


def key_recipient():
    return tlv(162, b'\x02\x01\x04' + tlv(48, tlv(4, b'PRIVATE-KEY-ID')) + algorithm(AES256_WRAP) + tlv(4, bytes(40)))


def password_recipient(iterations=1400000):
    params = tlv(48, tlv(4, b'PRIVATE-SALT') + tlv(2, iterations.to_bytes(3, 'big')))
    wrap = algorithm(PWRI_KEK, algorithm(AES256_CBC, tlv(4, b'PRIVATE-IV-12345')))
    return tlv(163, b'\x02\x01\x00' + algorithm(PBKDF2, params, tag=160) + wrap + tlv(4, bytes(48)))


def envelope(recipient=None, *, streamed=False, cipher=AES256_GCM, tag_bytes=16, icv=16, payload=b'ciphertext-control'):
    parameters = tlv(48, tlv(4, bytes(12)) + tlv(2, bytes([icv])))
    encrypted = (b'\xa0\x80' + tlv(4, payload[:5]) + tlv(4, payload[5:]) + b'\x00\x00') if streamed else tlv(128, payload)
    info = tlv(48, object_id(DATA) + algorithm(cipher, parameters) + encrypted)
    body = b'\x02\x01\x00' + tlv(49, recipient or key_recipient()) + info + tlv(4, bytes(tag_bytes))
    auth = b'\x30\x80' + body + b'\x00\x00' if streamed else tlv(48, body)
    return tlv(48, object_id(AUTH_ENVELOPE) + tlv(160, auth))


class CMSMetadataTests(unittest.TestCase):
    def test_shared_key_profile_observes_algorithms_without_identifier_or_ciphertext_bytes(self):
        result = observe_envelope(envelope())
        self.assertTrue(result['valid'])
        self.assertEqual(result['cipher'], AES256_GCM)
        self.assertEqual(result['encrypted_content_type'], DATA)
        self.assertEqual(result['tag_bytes'], 16)
        self.assertEqual(result['recipients'], [{'kind': 'key', 'wrap_algorithm': AES256_WRAP, 'identifier_bytes': 14, 'wrapped_key_bytes': 40}])
        self.assertNotIn('PRIVATE-KEY-ID', str(result))
        self.assertNotIn('ciphertext-control', str(result))

    def test_streamed_envelope_and_definite_envelope_have_the_same_observations(self):
        self.assertEqual(observe_envelope(envelope(streamed=True)), observe_envelope(envelope()))

    def test_password_profile_decodes_default_prf_and_iteration_count_without_salt_or_iv_bytes(self):
        result = observe_envelope(envelope(password_recipient()))
        self.assertTrue(result['valid'])
        profile = result['recipients'][0]
        self.assertEqual((profile['kind'], profile['iterations'], profile['prf']), ('password', 1400000, '1.2.840.113549.2.7'))
        self.assertEqual((profile['wrap_cipher'], profile['wrap_iv_bytes']), (AES256_CBC, 16))
        self.assertNotIn('PRIVATE-SALT', str(result))
        self.assertNotIn('PRIVATE-IV', str(result))

    def test_a_cipher_oid_inside_payload_cannot_replace_the_actual_content_algorithm(self):
        other = '2.16.840.1.101.3.4.1.6'
        result = observe_envelope(envelope(cipher=other, payload=object_id(AES256_GCM)))
        self.assertTrue(result['valid'])
        self.assertEqual(result['cipher'], other)

    def test_inconsistent_tags_unknown_recipients_truncation_and_trailing_values_are_refused(self):
        for data in (envelope(tag_bytes=12), envelope(icv=11), envelope(tlv(161, b'\x02\x01\x00')),
                     envelope()[:-1], envelope() + b'\x00\x00', object_id(AES256_GCM)):
            self.assertFalse(observe_envelope(data)['valid'])

    def test_recipient_count_is_bounded_and_mixed_shared_types_remain_distinct(self):
        self.assertFalse(observe_envelope(envelope(key_recipient() * 9))['valid'])
        result = observe_envelope(envelope(key_recipient() + password_recipient()))
        self.assertEqual([item['kind'] for item in result['recipients']], ['key', 'password'])

    def test_nonregular_files_do_not_block_the_profile_observer(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'ciphertext'
            os.mkfifo(path, mode=0o600)
            self.assertFalse(envelope_profile(path)['valid'])
