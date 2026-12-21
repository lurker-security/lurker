import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.cms_metadata import (AES256_CBC, AES256_GCM, AES256_WRAP, AUTH_ENVELOPE, DATA,
                                                    EC_PUBLIC_KEY, PBKDF2, PWRI_KEK, RSA_OAEP, SHA256,
                                                    envelope_profile, observe_envelope)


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


def certificate_id():
    attribute = tlv(48, object_id('2.5.4.3') + tlv(12, b'PRIVATE-ISSUER'))
    return tlv(48, tlv(48, tlv(49, attribute)) + b'\x02\x01\x01')


def rsa_recipient(digest=SHA256):
    params = tlv(48, tlv(160, algorithm(digest)))
    return tlv(48, b'\x02\x01\x00' + certificate_id() + algorithm(RSA_OAEP, params) + tlv(4, bytes(256)))


def ecdh_recipient():
    originator = tlv(160, tlv(161, algorithm(EC_PUBLIC_KEY) + tlv(3, b'\x00PRIVATE-POINT')))
    agreement = algorithm('1.3.133.16.840.63.0.2', algorithm(AES256_WRAP))
    encrypted_keys = tlv(48, tlv(48, certificate_id() + tlv(4, bytes(40))))
    return tlv(161, b'\x02\x01\x03' + originator + agreement + encrypted_keys)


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
    def test_rsa_and_ecdh_omit_keys_and_certificate_identity(self):
        result = observe_envelope(envelope(rsa_recipient() + ecdh_recipient()))
        self.assertTrue(result['valid'])
        rsa, ecdh = result['recipients']
        self.assertEqual((rsa['kind'], rsa['wrap_algorithm'], rsa['hash'], rsa['wrapped_key_bytes']),
                         ('rsa', RSA_OAEP, SHA256, 256))
        self.assertEqual((ecdh['kind'], ecdh['wrap_algorithm'], ecdh['wrapped_key_bytes']),
                         ('ecdh', AES256_WRAP, 40))
        self.assertNotIn('PRIVATE-', str(result))

    def test_nested_sha256_value_cannot_replace_the_oaep_digest(self):
        result = observe_envelope(envelope(rsa_recipient('1.3.14.3.2.26'), payload=object_id(SHA256)))
        self.assertEqual(result['recipients'][0]['hash'], '1.3.14.3.2.26')

    def test_reject_missing_or_incorrect_certificate_profile_fields(self):
        for data in (rsa_recipient().replace(object_id(RSA_OAEP), object_id('1.2.840.113549.1.1.1')),
                     ecdh_recipient().replace(object_id(EC_PUBLIC_KEY), object_id('1.2.840.10045.2.2')),
                     ecdh_recipient()[:-1], rsa_recipient()[:-1]):
            self.assertFalse(observe_envelope(envelope(data))['valid'])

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
