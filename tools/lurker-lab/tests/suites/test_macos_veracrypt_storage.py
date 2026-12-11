"""Verify that the Mac storage observer reads only its admitted provider."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos_veracrypt_storage import veracrypt_provider_filesystem


class MacVeraCryptProviderControls(unittest.TestCase):
    def test_xfs_reader_requires_the_admitted_name_and_held_extent(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        provider = directory / 'provider'
        block = b'XFSB' + bytes(508)
        provider.write_bytes(block + b'outside-superblock')
        info = provider.stat()
        volume = {'provider': str(provider), 'provider_identity': (info.st_dev, info.st_ino), 'provider_bytes': info.st_size}
        with patch('lurker_lab.suites.macos_veracrypt_storage.decode_xfs_superblock', return_value={'filesystem': 'xfs'}) as reader:
            self.assertEqual(veracrypt_provider_filesystem(volume, 'xfs'), {'filesystem': 'xfs'})
            reader.assert_called_once_with(block, info.st_size)
            with self.assertRaisesRegex(ValueError, 'admitted file identity'):
                veracrypt_provider_filesystem(volume | {'provider_bytes': info.st_size + 1}, 'xfs')
            alias = directory / 'alias'
            alias.symlink_to(provider)
            with self.assertRaises(OSError):
                veracrypt_provider_filesystem(volume | {'provider': str(alias)}, 'xfs')
            reader.assert_called_once()
