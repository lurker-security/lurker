"""Native MD text-shape controls; no device allocation or product acceptance."""

import unittest

from lurker_lab.suites.freebsd.freebsd_md_identity import freebsd_md_identity, freebsd_md_units


SOURCE = {'device': 6118498389081897868, 'inode': 192201, 'mode': 0o100600, 'uid': 0, 'gid': 0, 'links': 1, 'bytes': 536870912}
LISTING = '''Geom name: md0
Providers:
1. Name: md0
   Mediasize: 536870912 (512M)
   Sectorsize: 512
   Mode: r0w0e0
   label:
   cache: off
   file: /private/display filename is not the vnode identity
   type: vnode
   access: read-write
   compression: off
   length: 536870912
   ident: MD-DEV6118498389081897868-INO192201
   fwsectors: 0
   fwheads: 0
   unit: 0
'''


class FreeBSDMdIdentityControls(unittest.TestCase):
    def test_native_vnode_numbers_and_exact_geometry_are_preserved(self):
        value = freebsd_md_identity(LISTING, 'md0', SOURCE)
        self.assertEqual(value, {'schema': 1, 'system': 'FreeBSD', 'unit': 'md0', 'path': '/dev/md0', 'type': 'vnode',
            'bytes': 536870912, 'sector_bytes': 512, 'readonly': False, 'source_device': SOURCE['device'],
            'source_inode': SOURCE['inode'], 'identity_authority': 'geom-md-vnode-ident'})
        changed = LISTING.replace('display filename is not the vnode identity', 'α corrupted display')
        self.assertEqual(freebsd_md_identity(changed, 'md0', SOURCE), value)
        self.assertEqual(freebsd_md_identity(LISTING.replace('r0w0e0', 'r1w1e1'), 'md0', SOURCE), value)

    def test_reused_unit_cannot_match_a_different_source_inode_or_device(self):
        for field in ('device', 'inode', 'bytes'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                freebsd_md_identity(LISTING, 'md0', SOURCE | {field: SOURCE[field] + 512})

    def test_wrong_provider_readonly_non_vnode_and_changed_geometry_are_refused(self):
        substitutions = [('Geom name: md0', 'Geom name: md1'), ('1. Name: md0', '1. Name: md1'),
                         ('type: vnode', 'type: swap'), ('access: read-write', 'access: read-only'),
                         ('Sectorsize: 512', 'Sectorsize: 4096'), ('length: 536870912', 'length: 536870400'),
                         ('unit: 0', 'unit: 1'), ('Mediasize: 536870912', 'Mediasize: 536870400'),
                         ('MD-DEV6118498389081897868', 'MD-DEV06118498389081897868'), ('Mode: r0w0e0', 'Mode: unknown')]
        for before, after in substitutions:
            with self.subTest(before=before), self.assertRaises(ValueError):
                freebsd_md_identity(LISTING.replace(before, after), 'md0', SOURCE)

    def test_duplicate_identity_additional_provider_or_another_geom_is_never_accepted(self):
        for extra in ('ident: MD-DEV6118498389081897868-INO192201\n', '2. Name: md1\n', 'Geom name: md1\n', 'Consumers:\n'):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                freebsd_md_identity(LISTING + extra, 'md0', SOURCE)

    def test_original_source_requires_private_single_link_regular_file_metadata(self):
        for source in (SOURCE | {'links': 2}, SOURCE | {'mode': 0o100644}, SOURCE | {'bytes': True},
                       SOURCE | {'inode': 0}, SOURCE | {'device': 2**64}, SOURCE | {'extra': 1}):
            with self.assertRaises(ValueError):
                freebsd_md_identity(LISTING, 'md0', source)
        for unit in ('md00', '/dev/md0', 'md-1', 'md0.eli'):
            with self.assertRaises(ValueError):
                freebsd_md_identity(LISTING, unit, SOURCE)
        for text in ('', LISTING * 4096):
            with self.assertRaises(ValueError):
                freebsd_md_identity(text, 'md0', SOURCE)

    def test_unit_snapshot_accepts_empty_but_never_unknown_or_duplicate_names(self):
        self.assertEqual(freebsd_md_units(''), [])
        self.assertEqual(freebsd_md_units('md0 md12\n'), ['md0', 'md12'])
        for text in ('md0 md0', 'md00', '/dev/md0', 'md0.eli', 'not-a-unit', 'x'*65537):
            with self.assertRaises(ValueError):
                freebsd_md_units(text)
