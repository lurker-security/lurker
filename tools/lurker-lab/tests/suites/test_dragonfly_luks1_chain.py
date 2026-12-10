import unittest

from lurker_lab.suites.dragonfly_luks1_chain import dragonfly_chain_matches, dragonfly_luks1_session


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
        for changed in ({'identity': {'dev': 65280, 'ino': 515567}}, {'mapped': linear}, {'source': '/elsewhere'},
                        {'mounted': session['mounted'] | {'fsid': [1] * 8}},
                        {'mounted': session['mounted'] | {'target': '/elsewhere'}},
                        {'mounted': session['mounted'] | {'readonly': True}}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                dragonfly_luks1_session(claim, mount, name, session | changed)
