"""MD reference detection controls; no attachment, detach, or product credit."""

import unittest

from lurker_lab.suites.freebsd.freebsd_md_backing import freebsd_md_backing


LISTING = '''Geom name: md7
Providers:
1. Name: md7
Mediasize: 536870912 (512M)
Sectorsize: 512
Mode: r0w0e0
type: vnode
access: read-write
length: 536870912
ident: MD-DEV6118498389081897868-INO192201
unit: 7
'''


class FreeBSDMdBackingControls(unittest.TestCase):
    def test_native_vnode_identity_is_detected_for_every_extent_and_access_mode(self):
        expected = {'unit': 'md7', 'type': 'vnode', 'source_device': 6118498389081897868, 'source_inode': 192201}
        for text in (LISTING, LISTING.replace('read-write', 'read-only'), LISTING.replace('536870912', '1048576'),
                     LISTING.replace('Sectorsize: 512', 'Sectorsize: 4096')):
            self.assertEqual(freebsd_md_backing(text, 'md7'), expected)

    def test_native_non_vnode_types_cannot_hold_a_regular_backing_vnode(self):
        for kind in ('swap', 'malloc', 'preload', 'null'):
            text = LISTING.replace('type: vnode', 'type: ' + kind).replace('ident: MD-DEV6118498389081897868-INO192201\n', '')
            self.assertEqual(freebsd_md_backing(text, 'md7'),
                             {'unit': 'md7', 'type': kind, 'source_device': None, 'source_inode': None})

    def test_unknown_or_noncanonical_vnode_identity_never_proves_absence(self):
        for before, after in [('type: vnode', 'type: unknown'), ('ident: MD-DEV', 'unknown: MD-DEV'),
                              ('-INO192201', '-INO0'), ('-INO192201', '-INO0192201'),
                              ('6118498389081897868', '18446744073709551616'), ('unit: 7', 'unit: 8')]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                freebsd_md_backing(LISTING.replace(before, after), 'md7')

    def test_ambiguous_extra_provider_changed_geometry_and_unknown_access_refuse(self):
        bad = [LISTING + '2. Name: md8\n', LISTING + 'type: vnode\n', LISTING.replace('1. Name: md7', '1. Name: md8'),
               LISTING.replace('Sectorsize: 512', 'Sectorsize: 513'), LISTING.replace('length: 536870912', 'length: 512'),
               LISTING.replace('access: read-write', 'access: unknown'), LISTING.replace('Mode: r0w0e0', 'Mode: unknown')]
        for text in bad:
            with self.assertRaises(ValueError): freebsd_md_backing(text, 'md7')

    def test_native_unit_and_text_bounds_are_required(self):
        for unit in ('md07', '/dev/md7', 'md7.eli', None):
            with self.assertRaises(ValueError): freebsd_md_backing(LISTING, unit)
        for text in ('', None, LISTING.encode(), LISTING * 4096):
            with self.assertRaises(ValueError): freebsd_md_backing(text, 'md7')
