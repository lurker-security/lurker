"""GELI topology refusal controls; no device changes or product acceptance."""

import unittest

from lurker_lab.suites.freebsd.freebsd_geli_identity import freebsd_geli_identity


LISTING = '''Geom name: md0.eli
State: ACTIVE
EncryptionAlgorithm: AES-XTS
KeyLength: 256
Crypto: accelerated software
Version: 7
UsedKey: 0
Flags: AUTORESIZE
KeysAllocated: 1
KeysTotal: 1
Providers:
1. Name: md0.eli
   Mediasize: 536866816 (512M)
   Sectorsize: 4096
   Mode: r0w0e0
Consumers:
1. Name: md0
   Mediasize: 536870912 (512M)
   Sectorsize: 512
   Mode: r1w1e1
'''


class FreeBSDGeliIdentityControls(unittest.TestCase):
    def observe(self, text=LISTING, unit='md0', size=536870912):
        return freebsd_geli_identity(text, unit, size)

    def test_native_decrypted_geometry_and_original_md_consumer_are_bound(self):
        value = self.observe()
        self.assertEqual((value['provider'], value['consumer'], value['path']), ('md0.eli', 'md0', '/dev/md0.eli'))
        self.assertEqual((value['bytes'], value['sector_bytes'], value['source_bytes'], value['source_sector_bytes']),
                         (536866816, 4096, 536870912, 512))
        self.assertEqual((value['cipher'], value['key_bits'], value['version'], value['flags'], value['readonly']),
                         ('aes-xts', 256, 7, ['AUTORESIZE'], False))
        self.assertEqual(self.observe(LISTING.replace('md0', 'md72'), 'md72')['consumer'], 'md72')

    def test_open_counts_and_crypto_accelerator_do_not_change_stable_identity(self):
        value = self.observe()
        for text in (LISTING.replace('r0w0e0', 'r1w1e1').replace('Mode: r1w1e1\n', 'Mode: r2w2e2\n'),
                     LISTING.replace('accelerated software', 'hardware'), LISTING.replace('accelerated software', 'software'),
                     LISTING.replace('KeysAllocated: 1', 'KeysAllocated: 0')):
            self.assertEqual(self.observe(text), value)

    def test_guardian_partition_binds_the_original_encrypted_sector_and_extent(self):
        unit, length = 'vtbd1p1', 3221225472
        listing = (LISTING.replace('md0', unit).replace('536870912', str(length))
                   .replace('536866816', str(length - 512)).replace('Sectorsize: 4096', 'Sectorsize: 512')
                   .replace('KeysTotal: 1', 'KeysTotal: 6'))
        identity = freebsd_geli_identity(listing, unit, length, partition=True)
        self.assertEqual((identity['consumer'], identity['bytes'], identity['sector_bytes']), (unit, length - 512, 512))
        with self.assertRaises(ValueError):
            freebsd_geli_identity(listing, 'vtbd1p2', length, partition=True)
        with self.assertRaises(ValueError):
            freebsd_geli_identity(listing, unit, length)

    def test_native_partition_requires_the_selected_4096_byte_encrypted_sector(self):
        unit, length = 'vtbd1p1', 3221225984
        listing = (LISTING.replace('md0', unit).replace('536870912', str(length))
                   .replace('536866816', '3221225472'))
        identity = freebsd_geli_identity(listing, unit, length, partition=True, encrypted_sector_bytes=4096)
        self.assertEqual((identity['consumer'], identity['bytes'], identity['sector_bytes']), (unit, 3221225472, 4096))
        with self.assertRaises(ValueError):
            freebsd_geli_identity(listing, unit, length, partition=True)
        with self.assertRaises(ValueError):
            freebsd_geli_identity(listing, unit, length, partition=True, encrypted_sector_bytes=1024)

    def test_large_partition_matches_the_native_derived_keys_and_stripe_fields(self):
        unit, length = 'vtbd2p1', 6441385472
        listing = (LISTING.replace('md0', unit).replace('536870912', str(length))
                   .replace('536866816', '6441381888').replace('KeysTotal: 1', 'KeysTotal: 2')
                   .replace('KeysAllocated: 1', 'KeysAllocated: 2')
                   .replace('Sectorsize: 512\n', 'Sectorsize: 512\n   Stripesize: 0\n   Stripeoffset: 1048576\n'))
        self.assertEqual(freebsd_geli_identity(listing, unit, length, partition=True,
                                               encrypted_sector_bytes=4096)['bytes'], 6441381888)
        for old, new in (('KeysTotal: 2', 'KeysTotal: 1'), ('KeysAllocated: 2', 'KeysAllocated: 3'),
                         ('Stripeoffset: 1048576', 'Stripeoffset: 1048577'), ('Stripesize: 0\n', '')):
            with self.subTest(old=old), self.assertRaises(ValueError):
                freebsd_geli_identity(listing.replace(old, new), unit, length, partition=True, encrypted_sector_bytes=4096)

    def test_wrong_geom_provider_or_consumer_is_refused(self):
        for before, after in (('Geom name: md0.eli', 'Geom name: md1.eli'), ('1. Name: md0.eli', '1. Name: md1.eli'),
                              ('1. Name: md0\n', '1. Name: md1\n')):
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.observe(LISTING.replace(before, after))

    def test_readonly_inactive_or_changed_encryption_profile_is_refused(self):
        changes = [('State: ACTIVE', 'State: SUSPENDED'), ('AES-XTS', 'AES-CBC'), ('KeyLength: 256', 'KeyLength: 128'),
                   ('Version: 7', 'Version: 6'), ('UsedKey: 0', 'UsedKey: 1'), ('Flags: AUTORESIZE', 'Flags: NONE'),
                   ('Flags: AUTORESIZE', 'Flags: READ-ONLY, AUTORESIZE'), ('KeysAllocated: 1', 'KeysAllocated: 2'),
                   ('KeysTotal: 1', 'KeysTotal: 2'), ('accelerated software', 'UNKNOWN'), ('r1w1e1', 'r1w0e1'),
                   ('r1w1e1', 'r0w1e1'), ('r1w1e1', 'r1w1e0')]
        for before, after in changes:
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.observe(LISTING.replace(before, after))

    def test_changed_provider_or_consumer_extent_and_sector_size_is_refused(self):
        for before, after in [('536866816', '536870912'), ('536870912', '536870400'), ('Sectorsize: 4096', 'Sectorsize: 512'),
                              ('Sectorsize: 512', 'Sectorsize: 4096'), ('r0w0e0', 'unknown'), ('536866816', '0536866816')]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.observe(LISTING.replace(before, after))

    def test_extra_missing_repeated_or_reordered_native_topology_is_refused(self):
        bad = [LISTING + '2. Name: md1\n', LISTING + 'Geom name: md1.eli\n', LISTING + 'Mode: r1w1e1\n',
               LISTING + 'Consumers:\n', LISTING.replace('Consumers:', 'Providers:'), LISTING.replace('Providers:\n', ''),
               LISTING.replace('UsedKey: 0\n', ''), LISTING.replace('UsedKey: 0\n', 'UsedKey: 0\nUsedKey: 0\n'),
               LISTING.replace('KeysTotal: 1\n', 'KeysTotal: 1\nAuthenticationAlgorithm: HMAC/SHA256\n')]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.observe(text)

    def test_only_bounded_text_and_fixed_original_source_are_admitted(self):
        for text in ('', LISTING * 4096, None, LISTING.encode()):
            with self.assertRaises(ValueError):
                self.observe(text)
        for unit in ('md00', '/dev/md0', 'md0.eli', 'md-1', None):
            with self.assertRaises(ValueError):
                self.observe(unit=unit)
        for size in (True, 512, 536870400, '536870912', None):
            with self.assertRaises(ValueError):
                self.observe(size=size)
