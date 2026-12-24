from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.dragonfly.dragonfly_vnode_identity import decode_dragonfly_vnode, dragonfly_vnode_identity


class DragonFlyVnodeIdentityTests(unittest.TestCase):
    def test_vnode_identity_binds_the_unit_path_and_both_source_numbers(self):
        identity = {'device': 65280, 'inode': 515566}
        source = '/srv/build/lurker/protected/lab/fixture/source/image'
        packet = struct.pack('@i1024s4xI4xQ', 4, source.encode(), identity['device'], identity['inode'])
        observed = decode_dragonfly_vnode(packet, 4, source, identity)
        self.assertEqual(observed, {'unit': 4, 'source': source, **identity})
        for unit, path, current in ((5, source, identity), (4, source + '-old', identity),
                                    (4, source, identity | {'inode': 515567}),
                                    (4, source, identity | {'device': 65281})):
            with self.subTest(unit=unit, path=path, identity=current), self.assertRaises(ValueError):
                decode_dragonfly_vnode(packet, unit, path, current)

    @patch('lurker_lab.suites.dragonfly.dragonfly_vnode_identity.read_dragonfly_vnode')
    def test_only_a_retired_suite_duplicate_can_name_the_bound_original_inode(self, read_vnode):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary).resolve() / 'image'
            image.touch()
            alias = image.with_name('duplicate-source')
            info = image.stat()
            packet = struct.pack('@i1024s4xI4xQ', 4, bytes(alias), info.st_dev, info.st_ino)
            read_vnode.return_value = (4, 9, packet)
            with self.assertRaises(ValueError):
                dragonfly_vnode_identity('/dev/vn4', str(image))
            self.assertEqual(dragonfly_vnode_identity('/dev/vn4', str(image), allow_retired_duplicate=True),
                             {'unit': 4, 'source': str(image), 'device': info.st_dev, 'inode': info.st_ino,
                              'path': '/dev/vn4', 'rdev': 9})
            alias.symlink_to(image.with_name('missing'))
            with self.assertRaises(ValueError):
                dragonfly_vnode_identity('/dev/vn4', str(image), allow_retired_duplicate=True)
            alias.unlink()
            read_vnode.return_value = (4, 9, struct.pack('@i1024s4xI4xQ', 4, bytes(alias),
                                                      info.st_dev, info.st_ino + 1))
            with self.assertRaises(ValueError):
                dragonfly_vnode_identity('/dev/vn4', str(image), allow_retired_duplicate=True)
