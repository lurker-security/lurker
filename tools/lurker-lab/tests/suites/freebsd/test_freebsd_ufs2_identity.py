"""UFS2 native text controls; no mounted I/O or product qualification."""

import sys
import unittest

from lurker_lab.suites.freebsd.freebsd_ufs2_identity import freebsd_ufs2_identity


LISTING = '''magic\t19540119 (UFS2)
last mounted time\tThu Jan  1 00:00:00 1970
last modified time\tWed Dec  9 04:39:56 2026
superblock location\t65536\tid\t[ 6b18db9c 12b32089 ]
ncg\t4\tsize\t131071\tblocks\t126886
bsize\t32768\tshift\t15\tmask\t0xffff8000
fsize\t4096\tshift\t12\tmask\t0xfffff000
frag\t8\tshift\t3\tfsbtodb\t3
nbfree\t15857\tndir\t2\tnifree\t65532\tnffree\t28
cgrotor\t0\tfmod\t0\tronly\t0\tclean\t1
fsmnt\t
'''


class FreeBSDUfs2IdentityControls(unittest.TestCase):
    def observe(self, text=LISTING, size=536866816):
        return freebsd_ufs2_identity(text, size)

    def test_native_filesystem_id_and_exact_complete_extent_are_preserved(self):
        value = self.observe()
        expected = b''.join(word.to_bytes(4, sys.byteorder) for word in (0x6b18db9c, 0x12b32089)).hex()
        self.assertEqual((value['filesystem'], value['filesystem_id'], value['mount_id']),
                         ('ufs2', '6b18db9c12b32089', 'fsid:' + expected))
        self.assertEqual((value['bytes'], value['block_bytes'], value['fragment_bytes'], value['fragments'],
                          value['data_fragments'], value['groups']), (536866816, 32768, 4096, 131071, 126886, 4))

    def test_mutable_times_free_space_and_mount_name_are_not_persistent_identity(self):
        changed = LISTING.replace('15857', '15855').replace('1970', '2026').replace('clean\t1', 'clean\t0')
        changed = changed.replace('fsmnt\t', 'fsmnt\t/another/observed/mount')
        self.assertEqual(self.observe(changed), self.observe())

    def test_ufs_partition_requires_the_original_geli_extent(self):
        extent = 3 * 1024**3 - 4096
        listing = LISTING.replace('size\t131071', f'size\t{extent // 4096}')
        observed = freebsd_ufs2_identity(listing, extent, partition=True)
        self.assertEqual(observed['bytes'], extent)
        self.assertEqual(observed['mount_id'], self.observe()['mount_id'])
        for size, selected in ((extent + 4096, True), (extent - 512, True), (extent, False)):
            with self.subTest(size=size, partition=selected), self.assertRaises(ValueError):
                freebsd_ufs2_identity(listing, size, partition=selected)

    def test_veracrypt_partition_matches_the_last_complete_ufs_fragment(self):
        extent = 3 * 1024**3 + 512 - 2 * 128 * 1024
        count = extent // 4096
        listing = LISTING.replace('size\t131071', f'size\t{count}')
        observed = freebsd_ufs2_identity(listing, extent, partition=True, veracrypt=True)
        self.assertEqual((observed['bytes'], observed['fragments']), (extent, count))
        for size in (extent + 4096, extent - 1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                freebsd_ufs2_identity(listing, size, partition=True, veracrypt=True)
        with self.assertRaises(ValueError):
            freebsd_ufs2_identity(listing, extent, partition=True)

    def test_plain_ufs2_requires_the_full_memory_disk_and_its_own_superblock_geometry(self):
        plain = LISTING.replace('size\t131071', 'size\t131072')
        observed = freebsd_ufs2_identity(plain, 536870912, plain=True)
        self.assertEqual((observed['bytes'], observed['fragments']), (536870912, 131072))
        for content, size in ((LISTING, 536870912), (plain, 536866816)):
            with self.subTest(size=size), self.assertRaises(ValueError):
                freebsd_ufs2_identity(content, size, plain=True)

    def test_plain_ufs1_matches_its_native_format_and_extent(self):
        ufs1 = LISTING.replace('19540119 (UFS2)', '11954 (UFS1)\ttime\tThu Dec 10 22:04:43 2026')
        ufs1 = ufs1.replace('superblock location\t65536\tid', 'id').replace('size\t131071', 'size\t131072')
        result = freebsd_ufs2_identity(ufs1, 536870912, plain=True, filesystem='ufs1')
        self.assertEqual((result['filesystem'], result['fragments']), ('ufs1', 131072))
        self.assertEqual(result['mount_id'], self.observe()['mount_id'])
        self.assertNotIn('superblock_offset', result)
        for output, mode, filesystem in ((ufs1, True, 'ufs2'), (LISTING, True, 'ufs1'), (ufs1, False, 'ufs1')):
            with self.assertRaises(ValueError):
                freebsd_ufs2_identity(output, 536870912, plain=mode, filesystem=filesystem)

    def test_veracrypt_ufs2_requires_the_exact_decrypted_extent(self):
        unit = LISTING.replace('size\t131071', 'size\t131008')
        observed = freebsd_ufs2_identity(unit, 536608768, veracrypt=True)
        self.assertEqual((observed['bytes'], observed['fragments']), (536608768, 131008))
        with self.assertRaises(ValueError):
            freebsd_ufs2_identity(LISTING, 536608768, veracrypt=True)

    def test_ufs1_checks_the_extent_of_each_encrypted_provider(self):
        ufs1 = LISTING.replace('19540119 (UFS2)', '11954 (UFS1)\ttime\tThu Dec 10 22:04:43 2026')
        ufs1 = ufs1.replace('superblock location\t65536\tid', 'id')
        observed = freebsd_ufs2_identity(ufs1, 536866816, filesystem='ufs1')
        self.assertEqual((observed['filesystem'], observed['fragments']), ('ufs1', 131071))
        with self.assertRaises(ValueError):
            freebsd_ufs2_identity(ufs1, 536866816)
        with self.assertRaises(ValueError):
            freebsd_ufs2_identity(ufs1, 536608768, veracrypt=True, filesystem='ufs1')
        veracrypt = freebsd_ufs2_identity(ufs1.replace('size\t131071', 'size\t131008'), 536608768,
                                         veracrypt=True, filesystem='ufs1')
        self.assertEqual((veracrypt['filesystem'], veracrypt['fragments']), ('ufs1', 131008))

    def test_different_format_or_zero_filesystem_id_is_refused(self):
        for before, after in [('19540119 (UFS2)', '11954 (UFS1)'), ('6b18db9c', '00000000'),
                              ('12b32089', '00000000'), ('65536', '8192')]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.observe(LISTING.replace(before, after))

    def test_wrong_extent_inconsistent_block_geometry_and_unknown_sizes_are_refused(self):
        for before, after in [('131071', '131070'), ('126886', '131072'), ('32768', '16384'), ('4096', '2048'),
                              ('shift\t15', 'shift\t14'), ('0xffff8000', '0xffff8001'), ('frag\t8', 'frag\t4'),
                              ('fsbtodb\t3', 'fsbtodb\t2'), ('ncg\t4', 'ncg\t999999')]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.observe(LISTING.replace(before, after))

    def test_missing_repeated_and_malformed_identity_rows_are_refused(self):
        for line in LISTING.splitlines():
            if line.split()[0] not in {'magic', 'superblock', 'ncg', 'bsize', 'fsize', 'frag'}:
                continue
            for changed in (LISTING.replace(line + '\n', ''), LISTING + line + '\n', LISTING.replace(line, line + ' extra')):
                with self.subTest(line=line), self.assertRaises(ValueError):
                    self.observe(changed)

    def test_bounded_native_text_and_exact_provider_geometry_are_required(self):
        for text in ('', None, LISTING.encode(), LISTING * 4096, 'prefix\n' + LISTING):
            with self.assertRaises(ValueError):
                self.observe(text)
        for size in (536870912, 536866815, True, None, '536866816'):
            with self.assertRaises(ValueError):
                self.observe(size=size)
