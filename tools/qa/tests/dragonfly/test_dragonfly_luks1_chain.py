import unittest
from unittest.mock import patch

from lurker_lab.suites.dragonfly.dragonfly_luks1_chain import (dragonfly_chain_matches, dragonfly_hammer2_luks1_identity,
                                                    dragonfly_luks1_session)


class DragonFlyLuks1SessionTests(unittest.TestCase):
    def test_source_chain_uses_cipher_bound_in_the_original_claim(self):
        image, target = '/owned/source/image', '/owned/mnt'
        source = {'device': 65280, 'inode': 515566}
        for cipher in ('aes', 'serpent', 'twofish'):
            with self.subTest(cipher=cipher):
                profile = {'format': 'luks1', 'kdf_hash': 'sha256', 'cipher': f'{cipher}-xts-plain64',
                           'payload_offset': 512, 'payload_bytes': 1024}
                mount = {'system': 'DragonFly', 'mountpoint': target, 'filesystem': 'ufs', 'readonly': False,
                         'mount_id': 'fsid:aa', 'source': '/dev/mapper/crypt'}
                filesystem = {'system': 'DragonFly', 'filesystem': 'ufs1', 'mount_id': 'fsid:aa', 'bytes': 1024}
                chain = {'system': 'DragonFly', 'boot': 'boot', 'image': image, 'source': source, 'profile': profile,
                         'mount': mount, 'filesystem': filesystem, 'vnode': source | {'source': image, 'rdev': 1},
                         'metadata_vnode': {'rdev': 2}, 'linear': {'rdev': 3}, 'crypt': {'path': mount['source']},
                         'mappings': {'linear': {'devices': [1, 2], 'metadata_sectors': 1},
                                      'crypt': {'devices': [3], 'payload_sectors': 2}}}
                claim = {'image': image, 'source': source, 'profile': profile, 'mountpoint': target}
                self.assertEqual(dragonfly_chain_matches(chain, claim, 'boot'), cipher == 'aes')
                self.assertTrue(dragonfly_chain_matches(chain, claim | {'profile_cipher': cipher}, 'boot'))
                self.assertFalse(dragonfly_chain_matches(chain, claim | {'profile_cipher': 'camellia'}, 'boot'))
                hammer2 = chain | {'mount': mount | {'filesystem': 'hammer2', 'source': mount['source'] + '@DATA'},
                                   'filesystem': {'system': 'DragonFly', 'filesystem': 'hammer2', 'bytes': 1024,
                                                  'pfs_fsid': 'a1a2b3b4-c1c2-4321-841a-1234567890ab',
                                                  'cluster_uuid': 'b1b2c3c4-d1d2-4321-841a-1234567890ab'}}
                self.assertFalse(dragonfly_chain_matches(hammer2, claim, 'boot'))
                chosen = claim | {'filesystem': 'hammer2', 'profile_cipher': cipher}
                self.assertTrue(dragonfly_chain_matches(hammer2, chosen, 'boot'))
                hammer2['filesystem']['cluster_uuid'] = '00000000-0000-0000-0000-000000000000'
                self.assertFalse(dragonfly_chain_matches(hammer2, chosen, 'boot'))

    def test_original_file_mount_and_native_fsid_are_required(self):
        name = '46418-1796867215113369716-0'
        crypt = '/dev/mapper/lurker_luks1_' + name.replace('-', '_')
        linear = '/dev/mapper/lurker_linear_' + name.replace('-', '_')
        claim = {'image': '/owned/source/image', 'mountpoint': '/owned/mnt', 'source': {'device': 65280, 'inode': 515566}}
        fsid = [141, 4, 26, 107, 182, 75, 234, 95]
        mount = {'source': crypt, 'mount_id': 'fsid:' + bytes(fsid).hex()}
        session = {'id': name, 'version': 1, 'backend': 'luks1', 'physical': None, 'source': claim['image'],
                   'readonly': False, 'identity': {'dev': 65280, 'ino': 515566}, 'mapped': crypt,
                   'mounted': {'source': crypt, 'target': claim['mountpoint'], 'filesystem': 'ufs',
                               'readonly': False, 'fsid': fsid}}
        self.assertEqual(dragonfly_luks1_session(claim, mount, name, session), (crypt, linear))
        hammer2 = claim | {'filesystem': 'hammer2'}
        native = session | {'mounted': session['mounted'] | {'source': crypt + '@DATA', 'filesystem': 'hammer2'}}
        self.assertEqual(dragonfly_luks1_session(hammer2, mount | {'source': crypt + '@DATA'}, name, native), (crypt, linear))
        with self.assertRaises(ValueError):
            dragonfly_luks1_session(hammer2, mount, name, native)
        fuse_source = '/var/run/lurker-run/0/bsd/fuse-' + crypt.rsplit('/', 1)[-1]
        fuse = session | {'mounted': session['mounted'] | {'source': fuse_source, 'filesystem': 'fuse'}}
        for filesystem in ('ext4', 'exfat', 'ntfs'):
            case = claim | {'filesystem': filesystem}
            with self.subTest(filesystem=filesystem):
                self.assertEqual(dragonfly_luks1_session(case, mount | {'source': fuse_source}, name, fuse), (crypt, linear))
                with self.assertRaises(ValueError):
                    dragonfly_luks1_session(case, mount | {'source': '/dev/fuse'}, name, fuse)
        for changed in ({'identity': {'dev': 65280, 'ino': 515567}}, {'mapped': linear}, {'source': '/elsewhere'},
                        {'mounted': session['mounted'] | {'fsid': [1] * 8}},
                        {'mounted': session['mounted'] | {'target': '/elsewhere'}},
                        {'mounted': session['mounted'] | {'readonly': True}}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                dragonfly_luks1_session(claim, mount, name, session | changed)

    def test_hammer2_reads_both_ids_for_the_exact_data_pfs(self):
        target = '/owned/mnt'
        pfs, cluster = 'a1a2b3b4-c1c2-4321-841a-1234567890ab', 'b1b2c3c4-d1d2-4321-841a-1234567890ab'
        with patch('lurker_lab.suites.dragonfly.dragonfly_luks1_chain.dragonfly_storage_read', side_effect=[pfs, cluster]) as read:
            result = dragonfly_hammer2_luks1_identity(target, 4096, 'query')
            self.assertEqual(result, {'system': 'DragonFly', 'filesystem': 'hammer2', 'bytes': 4096,
                                      'pfs_fsid': pfs, 'cluster_uuid': cluster})
            self.assertEqual([call.args[1] for call in read.call_args_list], [
                ['/sbin/hammer2', '-s', target, command, 'DATA'] for command in ('pfs-fsid', 'pfs-clid')])
            for wrong in ('00000000-0000-0000-0000-000000000000', cluster.upper()):
                read.side_effect = [pfs, wrong]
                with self.assertRaises(ValueError):
                    dragonfly_hammer2_luks1_identity(target, 4096, 'query')
