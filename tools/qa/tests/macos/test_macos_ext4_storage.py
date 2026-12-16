"""Verify the binding and read-only observation for Mac ext4 file vaults."""

from pathlib import Path
import struct
import tempfile
import unittest
import uuid

from lurker_lab.suites.macos.macos_ext4_storage import ext4_mount_matches, ext4_provider_identity


class MacExt4StorageTests(unittest.TestCase):
    def test_mount_requires_original_writable_local_fskit_session(self):
        source = Path('/private/test/vault.hc')
        point = '/private/test/plain/mount'
        row = f'fuse-ext2 on {point} (fuse-t, local, fskit)'
        session = {'apple': False, 'readonly': False, 'kind': 'Ext4', 'source': str(source),
                   'source_dev': 11, 'source_ino': 12, 'mountpoint': point, 'mount_identity': row, 'mount_dev': 13}
        mount = {'source': 'fuse-ext2', 'filesystem': 'fuse-t', 'readonly': False, 'root': {'device': 13}}
        self.assertTrue(ext4_mount_matches(session, source, (11, 12), point, False, row, mount))
        for changed in ({'apple': True}, {'readonly': True}, {'source_ino': 19}, {'mount_dev': 20}, {'guardian': {}}):
            with self.subTest(changed=changed):
                self.assertFalse(ext4_mount_matches(session | changed, source, (11, 12), point, False, row, mount))
        remote = row.replace('local, ', '')
        self.assertFalse(ext4_mount_matches(session | {'mount_identity': remote}, source, (11, 12), point, False, remote, mount))

    def test_provider_superblock_requires_the_bound_private_file_and_extent(self):
        size = 4 * 1024**2
        filesystem = uuid.UUID('cfcc2f0c-b57a-4ea9-8cd3-4186c691f861')
        superblock = bytearray(1024)
        superblock[0x38:0x3a] = b'\x53\xef'
        superblock[0x68:0x78] = filesystem.bytes
        struct.pack_into('<I', superblock, 0x04, 1024)
        struct.pack_into('<I', superblock, 0x18, 2)
        struct.pack_into('<II', superblock, 0x5c, 4, 0x40)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'volume.dmg'
            with path.open('wb') as file:
                path.chmod(0o600)
                file.truncate(size)
                file.seek(1024)
                file.write(superblock)
            info = path.lstat()
            original = (info.st_dev, info.st_ino)
            observed = ext4_provider_identity(path, size, original, block=False)
            self.assertEqual((observed['filesystem_id'], observed['filesystem_bytes']), (str(filesystem), size))
            for extent, identity, native in ((size + 1, original, False), (size, (info.st_dev, info.st_ino + 1), False),
                                               (size, original, True)):
                with self.subTest(extent=extent, identity=identity, native=native):
                    with self.assertRaisesRegex(ValueError, 'provider changed'):
                        ext4_provider_identity(path, extent, identity, block=native)
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, 'provider changed'):
                ext4_provider_identity(path, size, original, block=False)
