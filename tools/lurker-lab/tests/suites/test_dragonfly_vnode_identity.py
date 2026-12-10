import struct
import unittest

from lurker_lab.suites.dragonfly_vnode_identity import decode_dragonfly_vnode


class DragonFlyVnodeIdentityTests(unittest.TestCase):
    def test_vnode_identity_binds_the_unit_path_and_both_source_numbers(self):
        identity = {'device': 65280, 'inode': 515566}
        source = '/var/db/lurker-lab/fixture/source/image'
        packet = struct.pack('@i1024s4xI4xQ', 4, source.encode(), identity['device'], identity['inode'])
        observed = decode_dragonfly_vnode(packet, 4, source, identity)
        self.assertEqual(observed, {'unit': 4, 'source': source, **identity})
        for unit, path, current in ((5, source, identity), (4, source + '-old', identity),
                                    (4, source, identity | {'inode': 515567}),
                                    (4, source, identity | {'device': 65281})):
            with self.subTest(unit=unit, path=path, identity=current), self.assertRaises(ValueError):
                decode_dragonfly_vnode(packet, unit, path, current)
