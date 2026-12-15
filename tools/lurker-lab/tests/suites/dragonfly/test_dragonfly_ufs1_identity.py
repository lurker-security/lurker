import sys
import unittest

from lurker_lab.suites.dragonfly.dragonfly_ufs1_identity import dragonfly_ufs1_identity


SUPERBLOCK = (
    'magic\t11954\ttime\tThu Dec 10 01:47:00 2026\n'
    'id\t[ 6b1a048d 5fea4bb6 ]\n'
    'cylgrp\tdynamic\tinodes\t4.4BSD\n'
    'nbfree\t32128\tndir\t1\tnifree\t64509\tnffree\t20\n'
    'ncg\t3\tncyl\t256\tsize\t261134\tblocks\t257045\n'
    'bsize\t16384\tshift\t14\tmask\t0xffffc000\n'
    'fsize\t2048\tshift\t11\tmask\t0xfffff800\n'
    'frag\t8\tshift\t3\tfsbtodb\t2\n'
)


class DragonFlyUfs1IdentityTests(unittest.TestCase):
    def test_native_superblock_matches_the_original_mount_and_provider(self):
        result = dragonfly_ufs1_identity(SUPERBLOCK, 534802432)
        fields = [int(value, 16).to_bytes(4, sys.byteorder) for value in ('6b1a048d', '5fea4bb6')]
        self.assertEqual(result['mount_id'], 'fsid:' + b''.join(fields).hex())
        self.assertEqual((result['filesystem'], result['block_bytes'], result['fragment_bytes']), ('ufs1', 16384, 2048))
        self.assertEqual((result['bytes'], result['groups']), (534802432, 3))

    def test_wrong_format_identifier_and_extent_are_refused(self):
        for before, after in (('11954', '19540119'), ('6b1a048d', '00000000'), ('0xffffc000', '0xffffffff'),
                              ('261134', '261133'), ('fsbtodb\t2', 'fsbtodb\t3')):
            with self.subTest(before=before), self.assertRaises(ValueError):
                dragonfly_ufs1_identity(SUPERBLOCK.replace(before, after), 534802432)
        with self.assertRaises(ValueError):
            dragonfly_ufs1_identity(SUPERBLOCK, 534800384)
