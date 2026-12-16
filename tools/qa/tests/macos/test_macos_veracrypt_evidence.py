import plistlib
import unittest

from lurker_lab.suites.macos.macos_veracrypt_evidence import mounted_dos_volume, veracrypt_listing


class MacVeraCryptEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.source = '/private/tmp/test path/source.hc'
        self.target = '/private/tmp/test path/mount'
        self.output = (f'Slot: 1\nVolume: {self.source}\nVirtual Device: /dev/disk4\n'
                       f'Mount Directory: {self.target}\nRead-Only: No\n').encode()
        self.details = {'MountPoint': self.target, 'DeviceNode': '/dev/disk4s1', 'ParentWholeDisk': 'disk4',
                        'FilesystemType': 'exfat', 'WritableVolume': True}

    def observe(self, listing=None, before=None, details=None, *, filesystem='exfat', include_uuid=False):
        return mounted_dos_volume(veracrypt_listing(0, self.output) if listing is None else listing,
                                  [] if before is None else before, self.source, self.target,
                                  plistlib.dumps(self.details if details is None else details),
                                  filesystem=filesystem, include_uuid=include_uuid)

    def test_original_path_and_native_partition_identity_match(self):
        self.assertEqual(self.observe(), {'device': 'disk4s1', 'parent': 'disk4', 'mountpoint': self.target})
        self.assertEqual(veracrypt_listing(1, b'Error: No volumes mounted.\n'), [])
        self.assertEqual(veracrypt_listing(0, b''), [])

    def test_reopen_identity_requires_native_volume_uuid_and_ownership_policy(self):
        uuid = '555E4CC2-C3B2-3D87-B241-C118591A6050'
        details = self.details | {'VolumeUUID': uuid, 'GlobalPermissionsEnabled': False}
        self.assertEqual(self.observe(details=details, include_uuid=True),
                         self.observe() | {'uuid': uuid.lower(), 'permissions': False})
        self.assertEqual(self.observe(details=details), self.observe())
        for change in ({'VolumeUUID': ''}, {'VolumeUUID': '00000000-0000-0000-0000-000000000000'},
                       {'GlobalPermissionsEnabled': 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.observe(details=details | change, include_uuid=True)

    def test_fat32_requires_the_exact_native_fat_variant(self):
        details = self.details | {'FilesystemType': 'msdos', 'FilesystemName': 'MS-DOS FAT32',
                                  'VolumeUUID': '555E4CC2-C3B2-3D87-B241-C118591A6050', 'GlobalPermissionsEnabled': False}
        observed = self.observe(details=details, filesystem='fat32', include_uuid=True)
        self.assertEqual(observed['uuid'], details['VolumeUUID'].lower())
        for name in ('MS-DOS FAT12', 'MS-DOS FAT16'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.observe(details=details | {'FilesystemName': name}, filesystem='fat32', include_uuid=True)

    def test_profile_keeps_only_public_fields_for_the_requested_source(self):
        observed = (self.output + b'Encryption Algorithm: AES\nKDF: HMAC-SHA-512\n'
                    b'Volume: /private/tmp/unrelated.hc\nEncryption Algorithm: Twofish\n')
        target, unrelated = veracrypt_listing(0, observed, profile_source=self.source)
        self.assertEqual(target['profile'], {'cipher': 'AES', 'kdf': 'HMAC-SHA-512'})
        self.assertNotIn('profile', unrelated)
        with self.assertRaisesRegex(ValueError, 'repeated native field'):
            veracrypt_listing(0, self.output + b'KDF: HMAC-SHA-512\nKDF: another\n', profile_source=self.source)

    def test_a_native_bsd_engine_can_leave_the_mount_path_to_the_platform_adapter(self):
        packet = self.output.replace(self.target.encode(), b'').replace(b'/dev/disk4', b'/dev/md0')
        [row] = veracrypt_listing(0, packet, profile_source=self.source, allow_empty_mount=True)
        self.assertEqual(row['device'], '/dev/md0')
        self.assertNotIn('mount', row)
        with self.assertRaises(ValueError):
            veracrypt_listing(0, packet)

    def test_wrong_or_existing_native_session_cannot_supply_the_case_mount(self):
        listing = veracrypt_listing(0, self.output)
        for rows, before in ((listing, listing), (listing * 2, []),
                             ([listing[0] | {'source': '/other/file.hc'}], []),
                             ([listing[0] | {'read_only': 'Yes'}], [])):
            with self.subTest(rows=rows, before=before), self.assertRaises(ValueError):
                self.observe(rows, before)
        for change in ({'DeviceNode': '/dev/disk7s1'}, {'ParentWholeDisk': 'disk7'}, {'WritableVolume': False},
                       {'MountPoint': '/other/mount'}, {'FilesystemType': 'apfs'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.observe(details=self.details | change)

    def test_failed_ambiguous_or_unstructured_list_is_refused(self):
        for exit_value, output in ((1, b'permission denied'), (0, b'unknown'), (0, self.output * 2),
                                   (0, self.output + b'Virtual Device: /dev/disk3\n')):
            with self.subTest(exit_value=exit_value, output=output), self.assertRaises(ValueError):
                veracrypt_listing(exit_value, output)
