import platform
import shutil
import unittest

from lurker_lab.suites.freebsd.freebsd_state import observe, parse_geom, parse_mounts, storage_restored


MESH = b'<mesh><class id="class"><name>DISK</name><geom id="geom"><class ref="class"/><provider id="provider"><geom ref="geom"/><name>disk0</name><mediasize>1048576</mediasize></provider></geom></class></mesh>'


class FreeBsdInventoryParserTests(unittest.TestCase):
    def test_mount_sources_targets_flags_and_fstab_fields_are_preserved(self):
        result = parse_mounts('zroot/ROOT/default\t/\tzfs\trw,nfsv4acls\t0 0\n/dev/md0 /private\\040mount ufs ro,nosuid 0 0\n')
        self.assertEqual(result[0], {"source": "zroot/ROOT/default", "target": "/", "type": "zfs", "flags": ["nfsv4acls", "rw"], "dump": 0, "pass": 0})
        self.assertEqual(result[1]["target"], "/private\\040mount")
        for invalid in ('', 'source relative ufs rw 0 0', 'source / ufs rw 0', 'source /bad\\escape ufs rw 0 0'):
            with self.assertRaises(ValueError):
                parse_mounts(invalid)

    def test_geom_keeps_geometry_and_binds_all_native_object_references(self):
        record = parse_geom(MESH)
        self.assertEqual(record, parse_geom(MESH + b'\0'))
        self.assertEqual(record["objects"], 3)
        self.assertIn('<mediasize>1048576</mediasize>', record["xml"])
        self.assertNotEqual(record["sha256"], parse_geom(MESH.replace(b'1048576', b'2097152'))["sha256"])
        for invalid in (MESH.replace(b'ref="geom"', b'ref="absent"'), MESH.replace(b'id="provider"', b'id="geom"')):
            with self.assertRaises(ValueError):
                parse_geom(invalid)

    def test_storage_restoration_permits_only_the_new_empty_eli_class(self):
        before_xml = MESH.replace(b'<mesh>', b'<mesh>\n  ')
        empty_eli = b'<class id="eli"><name>ELI</name></class>\n  '
        before = {'schema': 1, 'valid': True, 'mounts': parse_mounts('/dev/disk0 / ufs rw 1 1'),
                  'geom': parse_geom(before_xml)}
        after_xml = before_xml.replace(b'<mesh>\n  ', b'<mesh>\n  ' + empty_eli)
        after = before | {'geom': parse_geom(after_xml)}
        self.assertTrue(storage_restored(before, after))
        self.assertFalse(storage_restored(after, before))
        self.assertFalse(storage_restored(before, after | {'mounts': []}))
        for change in (after_xml.replace(b'<name>ELI</name>', b'<name>ELI</name><geom id="active"/>'),
                       after_xml.replace(b'<geom ref="geom"/>', b'<geom ref="eli"/>'),
                       after_xml.replace(b'1048576', b'2097152'),
                       after_xml.replace(b'<name>ELI</name>', b'<name>UNRELATED</name>')):
            with self.subTest(change=change):
                self.assertFalse(storage_restored(before, after | {'geom': parse_geom(change)}))

    def test_zfs_file_and_directory_accept_only_both_new_empty_classes(self):
        from lurker_lab.suites.freebsd.freebsd_preferences import FreeBSDPreferences
        from lurker_lab.suites.storage.storage_inventory import restored

        key = "freebsd/V01/geli/zfs/inner/file/mixed/cli/passphrase/aes/default"
        volume = b'<class id="zv"><name>ZFS::ZVOL</name></class>'
        device = b'<class id="zd"><name>ZFS::VDEV</name></class>'
        before = {"valid": True, "mounts": ["/"], "geom": parse_geom(MESH)}

        def observed(extra):
            return before | {"geom": parse_geom(MESH.replace(b"<mesh>", b"<mesh>" + extra))}

        after = observed(volume + device)
        directory = FreeBSDPreferences.__new__(FreeBSDPreferences)
        self.assertFalse(directory.storage_restored(before, after))
        directory.filesystem = 'zfs'
        self.assertTrue(directory.storage_restored(before, after))
        self.assertFalse(directory.storage_restored(before, after | {"mounts": []}))
        self.assertTrue(restored("FreeBSD", before, after, key=key))
        self.assertFalse(restored("FreeBSD", before, after, key=key.replace("/zfs/", "/ufs2/")))
        self.assertFalse(storage_restored(before, after))
        self.assertFalse(storage_restored(after, before, zfs=True))
        for extra in (volume, device, volume + device + volume.replace(b'"zv"', b'"other"'),
                      volume + device.replace(b"</class>", b'<geom id="busy"/></class>'),
                      volume + device.replace(b"ZFS::VDEV", b"UNRELATED")):
            with self.subTest(extra=extra):
                self.assertFalse(storage_restored(before, observed(extra), zfs=True))
                self.assertFalse(directory.storage_restored(before, observed(extra)))

    @unittest.skipUnless(platform.system() == 'FreeBSD', 'native FreeBSD mount and GEOM observations are required')
    def test_native_readonly_observation_is_complete_and_repeatable(self):
        first = observe(shutil.which('sudo'))
        second = observe(shutil.which('sudo'))
        self.assertTrue(first['valid'])
        self.assertGreater(first['geom']['objects'], 0)
        self.assertTrue(any(row['target'] == '/' for row in first['mounts']))
        self.assertEqual(first, second)
