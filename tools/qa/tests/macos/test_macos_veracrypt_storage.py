"""Verify that the Mac storage observer reads only its admitted provider."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos.macos_veracrypt_storage import MacNTFSVeraCryptStorage, veracrypt_provider_filesystem


class MacVeraCryptProviderControls(unittest.TestCase):
    def test_ntfs_admits_the_engine_mount_or_matching_native_session(self):
        self.enterContext(patch('lurker_lab.suites.macos.macos_guardian_evidence.registry_path',
                                return_value=Path('/private/var/folders/user/C/lurker-run/filesystems')))
        storage = MacNTFSVeraCryptStorage.__new__(MacNTFSVeraCryptStorage)
        storage.source = Path('/private/tmp/case/vault.hc')
        storage.source_identity = (2, 3)
        storage.mountpoint = '/private/tmp/case/mount'
        storage.registry_before = ['session-4-5']
        engine = {'source': str(storage.source), 'device': '/dev/disk12'}
        provider = Path('/private/tmp/.veracrypt_aux/volume.dmg')
        provider_id = (6, 7)
        row = f'/dev/disk12 on {storage.mountpoint} (ntfs, local, fskit)'
        auxiliary = f'VeraCrypt on {provider.parent} (macfuse, nosuid)'
        mount = {'root': {'device': 8}}
        native = {'apple': False, 'source': str(storage.source), 'source_dev': 2, 'source_ino': 3,
                  'image': str(provider), 'image_dev': 6, 'image_ino': 7, 'auxiliary_mount': auxiliary,
                  'mountpoint': storage.mountpoint, 'kind': 'Ntfs', 'readonly': False, 'pid': 0,
                  'native_device': '/dev/disk12', 'mount_identity': row, 'mount_dev': 8}
        args = (provider, provider_id, row, auxiliary, mount)
        with patch('lurker_lab.suites.macos.macos_veracrypt_storage.registry_sessions', return_value=storage.registry_before):
            storage.verify_session(engine | {'mount': storage.mountpoint}, *args)
            with self.assertRaisesRegex(ValueError, 'unexpected original session'):
                storage.verify_session(engine, *args)
        with (patch('lurker_lab.suites.macos.macos_veracrypt_storage.registry_sessions', return_value=['session-2-3', 'session-4-5']),
              patch('lurker_lab.suites.macos.macos_veracrypt_storage.private_session', return_value=native) as record):
            storage.verify_session(engine, *args)
            for changed in ({'image_ino': 9}, {'native_device': '/dev/disk7'}, {'mount_dev': 2}, {'readonly': True}):
                record.return_value = native | changed
                with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'registry does not match'):
                    storage.verify_session(engine, *args)

    def test_xfs_reader_requires_the_admitted_name_and_held_extent(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        provider = directory / 'provider'
        block = b'XFSB' + bytes(508)
        provider.write_bytes(block + b'outside-superblock')
        info = provider.stat()
        volume = {'provider': str(provider), 'provider_identity': (info.st_dev, info.st_ino), 'provider_bytes': info.st_size}
        with patch('lurker_lab.suites.macos.macos_veracrypt_storage.decode_xfs_superblock', return_value={'filesystem': 'xfs'}) as reader:
            self.assertEqual(veracrypt_provider_filesystem(volume, 'xfs'), {'filesystem': 'xfs'})
            reader.assert_called_once_with(block, info.st_size)
            with self.assertRaisesRegex(ValueError, 'admitted file identity'):
                veracrypt_provider_filesystem(volume | {'provider_bytes': info.st_size + 1}, 'xfs')
            alias = directory / 'alias'
            alias.symlink_to(provider)
            with self.assertRaises(OSError):
                veracrypt_provider_filesystem(volume | {'provider': str(alias)}, 'xfs')
            reader.assert_called_once()
