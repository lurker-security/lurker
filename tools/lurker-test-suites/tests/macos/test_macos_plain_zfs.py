import plistlib
import unittest

from lurker_lab.suites.macos.macos_plain_zfs import (
    administrator_zfs_directory_source,
    macos_zfs_backing_identity,
    macos_zfs_disk_identity,
    macos_zfs_file_label,
    macos_zfs_inventory,
    macos_zfs_mount_source,
    verify_macos_zfs_dataset_device,
)


class MacPlainZFSTests(unittest.TestCase):
    pool = 'lurker_qa_' + 'a' * 32
    image = '/private/tmp/case/backing.zfs'

    def label(self, path=None):
        return (f'physmem = 1048576 pages\nLABEL 0 \n    name: {self.pool!r}\n    pool_guid: 17\n'
                '    top_guid: 11\n    guid: 11\n    vdev_children: 1\n    vdev_tree:\n'
                f"        type: 'file'\n        guid: 11\n        path: {path or self.image!r}\n    labels = 0 1 2 3 \n")

    def output(self, *, leaf=None, label=None, mounted='yes', properties='cachefile\tnone\nreadonly\toff\n'):
        name = self.pool
        status = (f'  pool: {name}\n state: ONLINE\n  scan: none requested\nconfig:\n'
                  f' NAME STATE READ WRITE CKSUM\n {name} ONLINE 0 0 0\n'
                  f"   {leaf or '11'} ONLINE 0 0 0\nerrors: No known data errors\n")
        commands = {
            ('zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', name): f'{name}\t17\t267386880\tONLINE\n',
            ('zpool', 'status', '-g', name): status,
            ('zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', name):
                f'{name}\t35\tlegacy\t{mounted}\n',
            ('zpool', 'get', '-H', '-o', 'property,value', 'cachefile,readonly', name): properties,
            ('zdb', '-l', self.image): label or self.label(),
        }
        return lambda *argv: commands[argv]

    def test_pool_and_dataset_bind_to_the_only_original_file_on_mount_and_export(self):
        expected = {'filesystem': 'zfs', 'pool_guid': '17', 'dataset_guid': '35',
                    'filesystem_bytes': 267386880, 'vdev': self.image, 'vdev_guid': '11'}
        self.assertEqual(macos_zfs_backing_identity(self.pool, self.image, self.output(), mounted=True), expected)
        self.assertEqual(macos_zfs_backing_identity(self.pool, self.image, self.output(mounted='no'), mounted=False), expected)
        for output in (self.output(leaf='12'), self.output(label=self.label('/private/tmp/other/backing.zfs')), self.output(mounted='no'),
                       self.output(properties='cachefile\t/tmp/cache\nreadonly\toff\n'),
                       self.output(properties='cachefile\tnone\nreadonly\ton\n')):
            with self.assertRaises(ValueError):
                macos_zfs_backing_identity(self.pool, self.image, output, mounted=True)

    def test_full_file_label_binds_the_vdev_guid_even_when_status_shortens_paths(self):
        image = '/Users/test/' + 'case-' * 25 + '/payload/backing.zfs'
        self.assertEqual(macos_zfs_file_label(self.label(image), self.pool, image), ('17', '11'))
        for altered in (self.label(image).replace('guid: 11', 'guid: 0'), self.label(image).replace('vdev_children: 1', 'vdev_children: 2'),
                        self.label(image).replace("type: 'file'", "type: 'disk'")):
            with self.assertRaises(ValueError):
                macos_zfs_file_label(altered, self.pool, image)

    def test_virtual_disk_requires_its_current_live_path_and_matching_on_disk_guid(self):
        pool = self.pool.replace('lurker_qa_', 'lurker_')
        disk = '/dev/disk22s1'
        label = self.label('/dev/disk18s1').replace(self.pool, pool).replace("type: 'file'", "type: 'disk'")
        facts = {'filesystem': 'zfs', 'pool_guid': '17', 'dataset_guid': '35', 'filesystem_bytes': 267386880,
                 'vdev': disk, 'vdev_guid': '11'}

        def output(name, *args):
            if (name, args[0]) == ('zdb', '-l'):
                self.assertEqual(args[1], disk)
                return label
            if (name, args[0]) == ('zpool', 'status') and args[1] == '-P':
                return self.output(leaf=live_path)(name, 'status', '-g', self.pool).replace(self.pool, pool)
            return self.output()(name, *args[:-1], self.pool).replace(self.pool, pool)

        live_path = disk
        self.assertEqual(macos_zfs_disk_identity(pool, disk, 512 * 1024**2, output), facts)
        live_path = '/dev/disk23s1'
        with self.assertRaisesRegex(ValueError, 'different live virtual disk'):
            macos_zfs_disk_identity(pool, disk, 512 * 1024**2, output)
        live_path = disk
        label = label.replace('guid: 11', 'guid: 12')
        with self.assertRaises(ValueError):
            macos_zfs_disk_identity(pool, disk, 512 * 1024**2, output)

    def test_pool_inventory_and_generated_admin_program(self):
        self.assertEqual(macos_zfs_inventory(''), {})
        self.assertEqual(macos_zfs_inventory(f'existing\t10\n{self.pool}\t17\n'), {'existing': '10', self.pool: '17'})
        for text in ('a\t10\nb\t10\n', 'a\t10\na\t20\n', 'a\t0\n', 'no pools available\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                macos_zfs_inventory(text)
        program = administrator_zfs_directory_source()
        compile(program, '<plain-mac-zfs-admin>', 'exec')
        self.assertNotIn('from lurker_lab', program)

    def test_disk_arbitration_zfs_alias_requires_the_same_writable_pool_and_mount(self):
        target = '/private/tmp/case/payload/backing'
        source = '/dev/disk12s1'
        row = f'{source} on {target} (zfs, local, journaled)'
        self.assertEqual(macos_zfs_mount_source(self.pool, target, row), source)
        self.assertEqual(macos_zfs_mount_source(self.pool, target, row.replace(source, self.pool)), self.pool)
        for invalid in (row.replace(source, '/dev/disk12'), row.replace('local', 'read-only'),
                        row.replace(target, target + '-other')):
            with self.assertRaises(ValueError):
                macos_zfs_mount_source(self.pool, target, invalid)
        details = {'DeviceNode': source, 'DeviceIdentifier': 'disk12s1', 'MountPoint': target,
                   'FilesystemType': 'zfs', 'IORegistryEntryName': self.pool, 'VolumeName': self.pool, 'WritableVolume': True}
        verify_macos_zfs_dataset_device(self.pool, target, source, plistlib.dumps(details))
        for key, value in (('DeviceNode', '/dev/disk13s1'), ('IORegistryEntryName', 'other'),
                           ('MountPoint', target + '-other'), ('WritableVolume', False)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify_macos_zfs_dataset_device(self.pool, target, source, plistlib.dumps(details | {key: value}))


class VerifiedCreatorTests(unittest.TestCase):
    def setUp(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import Mock, patch
        from lurker_lab.suites.macos import macos_plain_zfs as zfs
        from lurker_lab.common.records import atomic_json, sha256_file

        self.zfs = zfs
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.creator = self.root / 'zpool-create'
        self.creator.write_bytes(b'creator')
        self.zpool = self.root / 'zpool'
        self.zpool.write_bytes(b'zpool')
        self.host = str(self.zpool), sha256_file(self.zpool)
        self.receipt = self.root / 'release.json'
        atomic_json(self.receipt, {'sha256': sha256_file(self.creator), 'source': zfs.inputs('macos-openzfs')['sha256'],
                                   'team': 'TEAM123456'})

        def verify(path, digest=None):
            actual = sha256_file(path)
            if digest is not None and digest != actual:
                raise ValueError('changed digest')
            return str(path), actual

        self.enterContext(patch.object(zfs, 'PREFIX', self.root))
        self.enterContext(patch.object(zfs, 'administrator_file', side_effect=verify))
        self.linkage = self.enterContext(patch.object(zfs, 'check_linkage'))
        self.lifecycle = Mock()
        self.lifecycle.native.side_effect = [b'', zfs.CAPABILITY, zfs.VERSIONS]

    def test_prerequisite_authenticates_creator_before_executing_it(self):
        result = self.zfs.verified_zpool_creator(self.lifecycle, self.host)
        self.assertEqual(result[0], str(self.creator))
        self.linkage.assert_called_once_with(self.creator)
        self.assertEqual([call.args[1][0] for call in self.lifecycle.native.call_args_list],
                         ['/usr/bin/codesign', str(self.creator), str(self.zpool)])

    def test_modified_creator_cannot_run(self):
        self.creator.write_bytes(b'other')
        with self.assertRaisesRegex(ValueError, 'changed digest'):
            self.zfs.verified_zpool_creator(self.lifecycle, self.host)
        self.lifecycle.native.assert_not_called()

    def test_driver_and_capability_drift_block_creation(self):
        for answers in ([b'', b'other'], [b'', self.zfs.CAPABILITY, b'zfs-kmod-2.3\n']):
            self.lifecycle.native.side_effect = answers
            with self.assertRaisesRegex(ValueError, 'must match'):
                self.zfs.verified_zpool_creator(self.lifecycle, self.host)
