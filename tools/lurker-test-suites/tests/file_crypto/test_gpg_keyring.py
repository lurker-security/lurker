import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.suites.file_crypto.gpg_keyring import LIMIT, observe_public_keys, public_key_profile


LISTING = ('tru::1:0:0:3:1:5\n'
           'pub:u:255:22:1234:1:0::u:::scESC:\n'
           'fpr:::::::::' + 'A' * 40 + ':\n'
           'uid:u::::::::Private fixture identity must not be published:\n'
           'sub:u:255:18:5678:1:0:::::e:\n'
           'fpr:::::::::' + 'B' * 64 + ':\n').encode()


class PublicGnuPGKeyProfileTests(unittest.TestCase):
    def test_primary_and_ecdh_subkey_are_observed_without_the_uid(self):
        result = observe_public_keys(LISTING)
        self.assertTrue(result['valid'])
        self.assertEqual(result['fingerprint'], 'A' * 40)
        self.assertEqual(result['encryption_subkeys'], [{'algorithm': 18, 'fingerprint': 'B' * 64}])
        self.assertNotIn('Private fixture identity', str(result))

    def test_only_the_independent_pq_control_accepts_a_pq_subkey(self):
        pq = LISTING.replace(b':255:18:', b':768:35:')
        self.assertTrue(observe_public_keys(pq, profile='pq')['valid'])
        self.assertFalse(observe_public_keys(pq)['valid'])
        self.assertFalse(observe_public_keys(LISTING, profile='pq')['valid'])

    def test_the_first_listing_must_have_a_single_primary_and_no_subkey(self):
        primary = LISTING.split(b'sub:')[0]
        self.assertTrue(observe_public_keys(primary, profile='primary')['valid'])
        self.assertFalse(observe_public_keys(primary.replace(b'scESC', b'cEC'), profile='primary')['valid'])
        self.assertFalse(observe_public_keys(LISTING, profile='primary')['valid'])
        self.assertFalse(observe_public_keys(primary.replace(b':255:22:', b':255:18:'), profile='primary')['valid'])

    def test_multiple_primary_keys_duplicate_fingerprints_and_private_records_are_refused(self):
        for data in (LISTING + LISTING, LISTING.replace(b'B' * 64, b'A' * 40),
                     LISTING.replace(b'pub:', b'sec:'), LISTING.replace(b'sub:', b'ssb:'),
                     LISTING.replace(b'B' * 64, b'not-a-fingerprint')):
            with self.subTest(data=data[:8]):
                self.assertFalse(observe_public_keys(data)['valid'])

    def test_incorrect_revoked_expired_or_missing_encryption_keys_are_refused(self):
        for data in (LISTING.replace(b':255:18:', b':768:8:'), LISTING.replace(b'sub:u:', b'sub:r:'),
                     LISTING.replace(b'sub:u:', b'sub:e:'), LISTING.replace(b':::::e:', b':::::s:'),
                     LISTING.split(b'sub:')[0]):
            self.assertFalse(observe_public_keys(data)['valid'])

    def test_oversized_nonascii_and_orphan_fingerprints_supply_no_raw_diagnostic(self):
        for data in (b'x' * (LIMIT + 1), b'\xff', b'fpr:::::::::' + b'A' * 40 + b':\n'):
            self.assertEqual(observe_public_keys(data)['problem'], 'invalid-public-recipient-listing')

    def test_only_a_bounded_private_regular_listing_can_be_read(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'listing'
            path.write_bytes(LISTING)
            path.chmod(0o600)
            self.assertTrue(public_key_profile(path)['valid'])
            path.chmod(0o644)
            self.assertFalse(public_key_profile(path)['valid'])
            path.unlink()
            os.mkfifo(path, mode=0o600)
            self.assertFalse(public_key_profile(path)['valid'])
