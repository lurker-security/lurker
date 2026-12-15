"""Check native Cryptomator format facts and the protected report projection."""

import base64
import json
import unittest

from lurker_lab.suites.directories.cryptomator_profile import cryptomator_create_profile


class CryptomatorProfileTests(unittest.TestCase):
    def setUp(self):
        def encoded(size):
            return base64.b64encode(bytes(range(size))).decode('ascii')

        self.header = {'typ': 'JWT', 'alg': 'HS256', 'kid': 'masterkeyfile:masterkey.cryptomator'}
        self.claims = {'format': 8, 'cipherCombo': 'SIV_GCM', 'shorteningThreshold': 220,
                       'jti': 'ce976f7a-7b92-4cc0-b4c1-c74a6aa17cf5'}
        self.keys = {'version': 999, 'scryptCostParam': 32768, 'scryptBlockSize': 8, 'scryptSalt': encoded(8),
                     'primaryMasterKey': encoded(40), 'hmacMasterKey': encoded(40), 'versionMac': encoded(32)}

    def config(self, header, claims):
        return b'.'.join(base64.urlsafe_b64encode(packet).rstrip(b'=')
                         for packet in (json.dumps(header).encode(), json.dumps(claims).encode(), bytes(32)))

    def test_format_eight_reports_wrapping_parameters_without_key_values(self):
        result = cryptomator_create_profile(self.config(self.header, self.claims), json.dumps(self.keys).encode())
        self.assertEqual((result['version'], result['cipher_combo'], result['scrypt_n'], result['signature_observation']),
                         (8, 'SIV_GCM', 32768, 'encoding-only'))
        self.assertNotIn(self.keys['primaryMasterKey'], json.dumps(result))
        self.assertNotIn(self.keys['scryptSalt'], json.dumps(result))

    def test_external_key_reference_wrong_cipher_and_changed_cost_refuse(self):
        for header, claims, keys in ((self.header | {'kid': 'masterkeyfile:other'}, self.claims, self.keys),
                                     (self.header, self.claims | {'cipherCombo': 'SIV_CTRMAC'}, self.keys),
                                     (self.header, self.claims, self.keys | {'scryptCostParam': 16384})):
            with self.assertRaises(ValueError):
                cryptomator_create_profile(self.config(header, claims), json.dumps(keys).encode())
