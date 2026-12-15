import unittest

from lurker_lab.suites.freebsd.freebsd_zfs_identity import freebsd_vault_pool_exported, read_freebsd_zfs_filesystem


class FreeBSDZfsIdentityTests(unittest.TestCase):
    pool = 'lurker_123_1796970000000000000_0'
    size = 536866816

    def native_output(self, leaf, *, cache='none', mounted='yes'):
        pool = self.pool
        answers = {
            ('/sbin/zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', pool):
                f'{pool}\t123456789\t520093696\tONLINE\n',
            ('/sbin/zpool', 'status', '-LP', pool):
                f'  pool: {pool}\n state: ONLINE\nconfig:\n\n'
                f'  NAME STATE READ WRITE CKSUM\n  {pool} ONLINE 0 0 0\n'
                f'    {leaf} ONLINE 0 0 0\n\nerrors: No known data errors\n',
            ('/sbin/zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', pool):
                f'{pool}\t987654321\tlegacy\t{mounted}\n',
            ('/sbin/zpool', 'get', '-H', '-o', 'value', 'cachefile', pool): cache + '\n',
        }
        return lambda argv: answers[tuple(argv)]

    def test_requires_the_native_leaf_and_original_dataset(self):
        for geli, leaf in ((True, '/dev/md4.eli'), (False, '/dev/md4')):
            with self.subTest(geli=geli):
                facts = read_freebsd_zfs_filesystem(self.pool, self.size, self.native_output(leaf), geli=geli)
                self.assertEqual(facts, {'filesystem': 'zfs', 'pool': self.pool, 'filesystem_id': '987654321',
                                         'pool_guid': '123456789', 'filesystem_bytes': 520093696, 'vdev': leaf})
        for leaf in ('/dev/md4', '/dev/vtbd0p2'):
            with self.assertRaisesRegex(ValueError, 'decrypted MD leaf'):
                read_freebsd_zfs_filesystem(self.pool, self.size, self.native_output(leaf), geli=True)
        with self.assertRaisesRegex(ValueError, 'legacy dataset'):
            read_freebsd_zfs_filesystem(self.pool, self.size, self.native_output('/dev/md4.eli', mounted='no'), geli=True)
        with self.assertRaisesRegex(ValueError, 'cache file'):
            read_freebsd_zfs_filesystem(self.pool, self.size, self.native_output('/dev/md4.eli', cache='-'), geli=True)

    def test_checks_export_against_pool_inventory_and_refuses_other_names(self):
        self.assertTrue(freebsd_vault_pool_exported(self.pool, lambda argv: 'zroot\n'))
        self.assertFalse(freebsd_vault_pool_exported(self.pool, lambda argv: f'zroot\n{self.pool}\n'))
        with self.assertRaisesRegex(ValueError, 'Lurker-created'):
            freebsd_vault_pool_exported('zroot', lambda argv: self.fail('queried an unrelated pool'))
