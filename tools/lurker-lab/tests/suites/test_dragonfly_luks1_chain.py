import unittest

from lurker_lab.suites.dragonfly_luks1_chain import dragonfly_luks1_session


class DragonFlyLuks1SessionTests(unittest.TestCase):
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
