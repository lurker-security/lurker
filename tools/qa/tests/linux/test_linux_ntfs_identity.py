"""Verify the NTFS boot sector and its exact writable mapper identity."""

from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.linux import linux_btrfs_features, linux_ntfs_case
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector, linux_ntfs_identity
from lurker_lab.suites.linux.linux_storage_identity import administrator_storage_source, linux_storage_route
from lurker_lab.suites.storage.storage_smoke import storage_open_chain_matches


class LinuxNtfsDriverTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = Mock(work=self.root, retained=[], recipe={'operation': 'cli-storage'})
        self.case.block.side_effect = CaseBlocked
        self.filesystems = self.enterContext(patch.object(Path, 'read_text', return_value='ntfs\nnodev\tfuseblk\n'))
        self.tools = {name: str(self.root / name) for name in ('mkntfs', 'modinfo', 'ntfs-3g', 'mount.ntfs-3g')}
        for path in self.tools.values():
            Path(path).touch()
        self.enterContext(patch('shutil.which', side_effect=lambda name, path: self.tools.get(name)))
        self.protect = self.enterContext(patch.object(linux_ntfs_case, 'root_path'))
        self.modules = {}

        def probe(label, argv, *_args, **_kwargs):
            log = self.root / label
            log.write_bytes(self.modules.get(argv[-1], b'not found'))
            return {'status': 'completed', 'exit': int(argv[-1] not in self.modules), 'log': str(log)}

        self.case.operation.side_effect = probe

    def select(self):
        return linux_ntfs_case.require_native_ntfs(self.case, SimpleNamespace(release='test'), {'PATH': '/usr/bin'})

    def test_registered_or_loadable_ntfs3_then_verified_writable_ntfs_take_priority(self):
        self.tools.pop('ntfs-3g')
        self.filesystems.return_value = 'ntfs3\n'
        self.assertEqual(self.select(), 'ntfs3')
        self.case.operation.assert_not_called()
        self.filesystems.return_value = 'ntfs\n'
        self.modules = {'ntfs3': b'NTFS3', 'ntfs': b' NTFS read-write filesystem driver\n'}
        self.assertEqual(self.select(), 'ntfs3')
        self.modules.pop('ntfs3')
        self.assertEqual(self.select(), 'ntfs')

    def test_missing_or_legacy_kernel_driver_uses_only_trusted_ntfs_3g(self):
        for operation in ('cli-storage', 'linux-directory-lifecycle'):
            self.case.recipe['operation'] = operation
            self.assertEqual(self.select(), 'ntfs-3g')
            evidence = self.case.add_evidence.call_args.args[1]
            self.assertEqual((evidence['driver'], evidence['mount_type']), ('ntfs-3g', 'fuseblk'))
            self.modules['ntfs'] = b'NTFS read-only filesystem driver'

    def test_missing_or_unsafe_helper_blocks_before_use(self):
        self.tools.pop('mount.ntfs-3g')
        with self.assertRaises(CaseBlocked):
            self.select()
        self.assertEqual(self.case.block.call_args.args[1]['capability'], 'tool.mount.ntfs-3g')

        def unsafe(path, **_kwargs):
            if path.name == 'ntfs-3g':
                raise ValueError('unsafe executable')

        self.protect.side_effect = unsafe
        with self.assertRaises(CaseBlocked):
            self.select()
        self.assertEqual(self.case.block.call_args.args[1]['problem'], 'unsafe executable')


class LinuxNtfsIdentityTests(unittest.TestCase):
    def test_serial_and_metadata_extent_describe_the_original_mapper(self):
        packet = bytearray(512)
        packet[3:11] = b'NTFS    '
        packet[510:512] = b'\x55\xaa'
        struct.pack_into('<HB', packet, 11, 512, 8)
        struct.pack_into('<QQQ', packet, 0x28, 8191, 4, 512)
        struct.pack_into('<Q', packet, 0x48, 0x123456789abcdef0)
        observed = decode_ntfs_boot_sector(bytes(packet), 4194304)
        self.assertEqual(observed, {'filesystem': 'ntfs', 'filesystem_id': '123456789abcdef0',
                                    'filesystem_bytes': 4193792, 'sector_bytes': 512, 'cluster_bytes': 4096,
                                    'mft_cluster': 4, 'mft_mirror_cluster': 512})
        with self.assertRaisesRegex(ValueError, 'extent'):
            decode_ntfs_boot_sector(bytes(packet), 4194304 - 1024)
        struct.pack_into('<Q', packet, 0x38, 1024)
        with self.assertRaisesRegex(ValueError, 'master file table'):
            decode_ntfs_boot_sector(bytes(packet), 4194304)

    def test_mount_of_a_different_device_refuses_before_a_native_read(self):
        mount = {'source': '/dev/mapper/lurker_test', 'mount_root': '/', 'readonly': False, 'filesystem_device': '253:8'}
        mapper = {'path': '/dev/dm-7', 'name': 'lurker_test', 'device': '253:7', 'readonly': False}
        with patch('os.geteuid', return_value=0), patch('os.open') as opening:
            for driver in ('ntfs3', 'ntfs', 'fuseblk'):
                with self.assertRaisesRegex(ValueError, 'writable mapper'):
                    linux_ntfs_identity(mount | {'filesystem': driver}, mapper)
            with self.assertRaisesRegex(ValueError, 'assigned mapper'):
                linux_ntfs_identity(mount | {'filesystem': 'fuseblk', 'source': '/dev/dm-8', 'filesystem_device': '253:7'}, mapper)
        opening.assert_not_called()

    def test_ntfs_3g_requires_the_selected_driver_and_the_original_mapper_extent(self):
        size = 512 * 1024**2 - 256 * 1024
        identity = SimpleNamespace(system='Linux', boot='boot')
        claim = {'image': '/fixture/image', 'source': {'inode': 1}, 'mountpoint': '/fixture/mnt',
                 'filesystem': {'type': 'ntfs'}, 'luks_format': 'tcrypt', 'profile': {'format': 'tcrypt', 'payload_bytes': size}}
        mount = {'filesystem': 'fuseblk', 'mountpoint': claim['mountpoint'], 'filesystem_device': '253:7'}
        mapper = {'device': '253:7', 'bytes': size, 'loop': '/dev/loop7', 'readonly': False,
                  'target': {'target': 'crypt', 'status_payload_empty': True, 'length_sectors': size // 512}}
        native = {'filesystem': 'ntfs', 'device': '253:7', 'filesystem_id': '1111222233334444',
                  'filesystem_bytes': size - 512, 'sector_bytes': 512}
        chain = claim | {'system': 'Linux', 'boot': 'boot', 'mount': mount, 'mapper': mapper, 'ntfs': native,
                         'loop': {'loop': mapper['loop'], 'autoclear': True, 'readonly': False}}
        self.assertTrue(storage_open_chain_matches(chain, claim, identity, ntfs_driver='ntfs-3g'))
        for driver in ('ntfs', 'ntfs3', 'fuseblk', None):
            self.assertFalse(storage_open_chain_matches(chain, claim, identity, ntfs_driver=driver))
        for change in ({'device': '253:8'}, {'filesystem_bytes': size - 1024}):
            self.assertFalse(storage_open_chain_matches(chain | {'ntfs': native | change}, claim, identity, ntfs_driver='ntfs-3g'))
        with patch.object(linux_btrfs_features, 'observe_file_features', return_value={}):
            guard = Mock()
            guard.check.return_value = mount
            result = linux_btrfs_features.observe_ntfs_features(guard, native, 65534)
            self.assertEqual(result['journal']['filesystem_id'], native['filesystem_id'])

    def test_ntfs_requires_its_own_native_filesystem_observer(self):
        request = {'filesystem': {'type': 'ntfs'}}
        owner = {'host_id': 'archlinux'}
        self.assertEqual(linux_storage_route(request, owner, native_filesystem='ntfs'), request['filesystem'])
        with self.assertRaises(ValueError):
            linux_storage_route(request, owner, native_filesystem='ext4')
        compile(administrator_storage_source(native_filesystem='ntfs', luks_format='tcrypt'), 'ntfs-tcrypt-observer', 'exec')
        compile(administrator_storage_source(native_filesystem='ntfs', luks_format='luks1'), 'ntfs-luks1-observer', 'exec')
        source = administrator_storage_source(native_filesystem='ntfs')
        compile(source, 'ntfs-mapper-observer', 'exec')
        self.assertIn('def linux_ntfs_identity(', source)
        self.assertNotIn('def linux_ntfs_identity(', administrator_storage_source())
