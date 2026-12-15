import json
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from lurker_lab.suites.freebsd import freebsd_fuse_filesystem as fuse


class FreeBSDFuseFilesystemControls(unittest.TestCase):
    def test_exfat_can_use_512_byte_logical_sectors_on_a_4096_byte_provider(self):
        self.assertTrue(fuse.freebsd_fuse_sector_matches('exfat', 512, 4096))
        self.assertTrue(fuse.freebsd_fuse_sector_matches('exfat', 512, 512))
        self.assertFalse(fuse.freebsd_fuse_sector_matches('exfat', 1024, 4096))
        self.assertFalse(fuse.freebsd_fuse_sector_matches('ntfs', 512, 4096))

    def test_observer_runs_in_isolation_and_rejects_an_unbound_request(self):
        for filesystem in fuse.FREEBSD_MD_FILESYSTEM_MOUNTS:
            code = fuse.administrator_freebsd_veracrypt_md_source(filesystem)
            result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', code], input=b'{}', capture_output=True,
                                    check=False, timeout=5)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)['state'], 'refused')
            self.assertFalse(result.stderr)

    def test_held_provider_uses_its_native_sector_size_and_rejects_a_changed_node(self):
        provider = SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_uid=0, st_dev=1, st_ino=2, st_rdev=3)
        sector = b'\x00' * 4096
        expected = {'filesystem_id': '12345678', 'sector_bytes': 512}
        with (patch.object(fuse.os, 'lstat', return_value=provider) as current,
              patch.object(fuse.os, 'fstat', return_value=provider),
              patch.object(fuse.os, 'open', return_value=11), patch.object(fuse.os, 'close') as close,
              patch.object(fuse.os, 'pread', return_value=sector) as read,
              patch.object(fuse, 'decode_exfat_boot_sector', return_value=expected) as parse):
            self.assertEqual(fuse.read_freebsd_fuse_filesystem('/dev/md1.eli', 'exfat', 536866816, 4096), expected)
            self.assertEqual(read.call_args_list, [call(11, 4096, 0), call(11, 4096, 0)])
            parse.assert_called_once_with(sector[:512], 536866816)
            close.assert_called_once_with(11)
            current.side_effect = [provider, SimpleNamespace(**(vars(provider) | {'st_rdev': 4}))]
            with self.assertRaisesRegex(ValueError, 'changed during'):
                fuse.read_freebsd_fuse_filesystem('/dev/md1.eli', 'exfat', 536866816, 4096)

    def test_ext4_reads_the_aligned_window_and_checks_its_extent(self):
        contents = bytes(range(256)) * 16
        size = 536866816
        expected = {'filesystem': 'ext4', 'filesystem_bytes': size, 'block_bytes': 4096, 'has_journal': True}
        with (patch.object(fuse, 'read_freebsd_md_header', return_value=contents) as read,
              patch.object(fuse, 'decode_ext4_superblock', return_value=expected) as parse):
            self.assertEqual(fuse.read_freebsd_ext4_filesystem('/dev/md1.eli', size, 4096), expected)
            read.assert_called_once_with('/dev/md1.eli', 4096)
            parse.assert_called_once_with(contents[1024:2048], size)
            parse.return_value = expected | {'filesystem_bytes': size - 4096}
            with self.assertRaisesRegex(ValueError, 'extent differs'):
                fuse.read_freebsd_ext4_filesystem('/dev/md1.eli', size, 4096)

    def test_hammer2_requires_the_native_signature_and_both_data_uuids(self):
        fsid = 'a1a2b3b4-c1c2-4321-841a-1234567890ab'
        clid = 'b1b2c3c4-d1d2-4321-841a-1234567890ab'
        path, mount, size = '/dev/md1.eli', '/fixture/mount', 536866816
        signature = bytes.fromhex('11201705324d4148') + bytes(4088)

        def query(argv):
            self.assertEqual(argv[:3], ['/usr/local/sbin/hammer2', '-s', mount])
            self.assertEqual(argv[4:], ['DATA'])
            return {'pfs-fsid': fsid, 'pfs-clid': clid}[argv[3]] + '\n'

        with patch.object(fuse, 'read_freebsd_md_header', return_value=signature) as read:
            facts = fuse.read_freebsd_hammer2_filesystem(path, mount, size, query)
            self.assertEqual(facts, {'filesystem': 'hammer2', 'provider_bytes': size,
                                     'filesystem_id': fsid, 'cluster_uuid': clid})
            read.assert_called_once_with(path, 4096, stable_prefix=8)
            with self.assertRaisesRegex(ValueError, 'DATA lacks'):
                fuse.read_freebsd_hammer2_filesystem(path, mount, size, lambda argv: '00000000-0000-0000-0000-000000000000')
            read.return_value = bytes(4096)
            with self.assertRaisesRegex(ValueError, 'volume signature'):
                fuse.read_freebsd_hammer2_filesystem(path, mount, size, query)
