"""Independent KEMRecipientInfo structure controls, without native cryptography."""

import unittest

from lurker_lab.suites.file_crypto.cms_metadata import AES256_WRAP, HKDF_SHA256, KEM_OTHER_RECIPIENT, ML_KEM_768, ML_KEM_1024, observe_envelope
from file_crypto.test_cms_metadata import algorithm, envelope, key_recipient, object_id, password_recipient, tlv


def kem_recipient(*, kem=ML_KEM_768, ciphertext=None, identifier=None, version=b'\x00', kek=b'\x20',
                  ukm=None, outer=KEM_OTHER_RECIPIENT, kdf=HKDF_SHA256, extra=b''):
    issuer = tlv(48, tlv(49, tlv(48, object_id('2.5.4.3') + tlv(12, b'PRIVATE-ISSUER-NAME'))))
    rid = tlv(48, issuer + tlv(2, b'\x01')) if identifier is None else identifier
    encapsulation = b'PRIVATE-ENCAPSULATION-' + bytes((1088 if kem == ML_KEM_768 else 1568) - 22) if ciphertext is None else ciphertext
    body = (tlv(2, version) + rid + algorithm(kem) + tlv(4, encapsulation) + algorithm(kdf) + tlv(2, kek)
            + (tlv(160, tlv(4, ukm)) if ukm is not None else b'') + algorithm(AES256_WRAP) + tlv(4, bytes(40)) + extra)
    return tlv(164, object_id(outer) + tlv(48, body))


class CMSKEMMetadataTests(unittest.TestCase):
    def test_two_kem_recipients_have_distinct_algorithms_lengths_and_no_sensitive_values(self):
        result = observe_envelope(envelope(kem_recipient() + kem_recipient(kem=ML_KEM_1024)))
        self.assertTrue(result['valid'], result)
        recipients = result['recipients']
        self.assertEqual([item['kem_algorithm'] for item in recipients], [ML_KEM_768, ML_KEM_1024])
        self.assertEqual([item['encapsulation_bytes'] for item in recipients], [1088, 1568])
        for item in recipients:
            self.assertEqual((item['kind'], item['kdf'], item['kek_bytes'], item['wrap_algorithm'], item['wrapped_key_bytes']),
                             ('kem', HKDF_SHA256, 32, AES256_WRAP, 40))
            self.assertEqual((item['kem_parameters'], item['kdf_parameters'], item['wrap_parameters']), ('absent',) * 3)
            self.assertEqual(item['identifier_kind'], 'issuer-and-serial')
            self.assertIsNone(item['ukm_bytes'])
        self.assertNotIn('PRIVATE-', str(result))

    def test_key_identifier_and_explicit_ukm_are_observed_only_as_lengths(self):
        result = observe_envelope(envelope(kem_recipient(identifier=tlv(128, b'PRIVATE-KEY-ID'), ukm=b'PRIVATE-UKM')))
        self.assertTrue(result['valid'], result)
        item = result['recipients'][0]
        self.assertEqual((item['identifier_kind'], item['identifier_bytes'], item['ukm_bytes']), ('subject-key-identifier', 14, 11))
        self.assertNotIn('PRIVATE-', str(result))

    def test_mixed_shared_and_kem_recipients_remain_distinct(self):
        result = observe_envelope(envelope(password_recipient() + key_recipient() + kem_recipient() + kem_recipient(kem=ML_KEM_1024)))
        self.assertTrue(result['valid'], result)
        self.assertEqual([item['kind'] for item in result['recipients']], ['password', 'key', 'kem', 'kem'])

    def test_payload_oid_does_not_replace_the_kem_or_derivation_algorithm(self):
        other = '1.2.3.4'
        result = observe_envelope(envelope(kem_recipient(kem=other, kdf=other, ciphertext=object_id(ML_KEM_768) + object_id(HKDF_SHA256))))
        self.assertTrue(result['valid'], result)
        self.assertEqual((result['recipients'][0]['kem_algorithm'], result['recipients'][0]['kdf']), (other, other))

    def test_unknown_other_type_versions_key_lengths_and_extra_fields_are_refused(self):
        for value in (kem_recipient(outer='1.2.3.4'), kem_recipient(version=b'\x01'), kem_recipient(kek=b'\x00'),
                      kem_recipient(kek=b'\x01\x00\x00'), kem_recipient(ciphertext=b''), kem_recipient(extra=tlv(5, b''))):
            with self.subTest(value=value[:12].hex()):
                self.assertFalse(observe_envelope(envelope(value))['valid'])

    def test_recipient_identifier_choices_require_their_defined_structure(self):
        issuer = tlv(48, b'')
        for identifier in (tlv(128, b''), tlv(128, bytes(65)), tlv(4, b'PRIVATE-KEY-ID'),
                           tlv(48, issuer + tlv(2, b'\x00')), tlv(48, issuer + tlv(2, b'\x80')),
                           tlv(48, issuer + tlv(2, bytes(21))), tlv(48, tlv(4, b'issuer') + tlv(2, b'\x01'))):
            self.assertFalse(observe_envelope(envelope(kem_recipient(identifier=identifier)))['valid'])
