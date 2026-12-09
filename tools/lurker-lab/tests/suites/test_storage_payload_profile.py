"""Persistent storage identity comparison and assigned payload profile controls."""

import unittest

from lurker_lab.suites.storage_payload_profile import stable_storage_chain, storage_payload_profile


class StoragePayloadProfileControls(unittest.TestCase):
    def test_freebsd_and_linux_paths_sudo_and_filesystems_are_not_interchangeable(self):
        self.assertEqual(storage_payload_profile('installed-freebsd-storage-v1'),
                         {'system': 'FreeBSD', 'directory': 'freebsd-storage-fixtures', 'sudo': '/usr/local/bin/sudo',
                          'filesystem': 'ufs', 'native_control': False})
        self.assertNotEqual(storage_payload_profile('installed-linux-storage-v1'), storage_payload_profile('native-linux-encrypted-control-v1'))
        for name in (None, [], 'native-freebsd-storage-v1', 'payload-v1'):
            with self.assertRaises(ValueError): storage_payload_profile(name)

    def test_only_live_btrfs_allocation_usage_is_excluded_from_stable_identity(self):
        original = {'system': 'Linux', 'btrfs': {'filesystem_uuid': 'original', 'bytes_used': 4096}, 'source': {'inode': 73}}
        changed = original | {'btrfs': original['btrfs'] | {'bytes_used': 8192}}
        self.assertEqual(stable_storage_chain(original), stable_storage_chain(changed))
        changed = original | {'source': {'inode': 74}}
        self.assertNotEqual(stable_storage_chain(original), stable_storage_chain(changed))
        self.assertEqual(original['btrfs']['bytes_used'], 4096)

    def test_freebsd_retains_every_superblock_provider_and_source_identity_field(self):
        original = {'system': 'FreeBSD', 'ufs2': {'filesystem_id': 'original'}, 'geli': {'provider': 'md7.eli'}}
        self.assertEqual(stable_storage_chain(original), original)
        for changed in (original | {'ufs2': {'filesystem_id': 'foreign'}}, original | {'geli': {'provider': 'md8.eli'}}):
            self.assertNotEqual(stable_storage_chain(original), stable_storage_chain(changed))

    def test_unknown_mixed_or_missing_native_filesystem_never_has_a_stable_chain(self):
        for value in (None, {}, {'system': 'FreeBSD', 'btrfs': {}}, {'system': 'Linux', 'ufs2': {}},
                      {'system': 'FreeBSD', 'ufs2': {}, 'btrfs': {}}, {'system': 'Darwin', 'btrfs': {}}):
            self.assertIsNone(stable_storage_chain(value))
