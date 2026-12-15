import unittest

from lurker_lab.suites.dragonfly.dragonfly_mapper_identity import dragonfly_luks1_mappers


LINEAR = {'deps': '2 dependencies\t: (8, 504430639) (8, 504430631)', 'status': '0 4040 linear\n4040 1044536 linear'}
CRYPT = {'deps': '1 dependencies\t: (37, 504430599)', 'status': '0 1044536 crypt'}
FIXTURE = {'original_device': 504432679, 'metadata_vnode': 504432687, 'linear_device': 504440071,
           'payload_offset': 2068480, 'payload_bytes': 534802432}


class DragonFlyMapperIdentityTests(unittest.TestCase):
    def test_native_dependencies_and_target_extents_match_the_fixture(self):
        result = dragonfly_luks1_mappers(LINEAR, CRYPT, **FIXTURE)
        self.assertEqual(result['linear'], {'devices': [504432679, 504432687], 'metadata_sectors': 4040})
        self.assertEqual(result['crypt'], {'devices': [504440071], 'payload_sectors': 1044536})
        older = CRYPT | {'deps': CRYPT['deps'].replace('(37,', '(0,')}
        self.assertEqual(dragonfly_luks1_mappers(LINEAR, older, **FIXTURE), result)

    def test_distinct_devices_and_segments_are_required(self):
        for reading in (LINEAR | {'deps': LINEAR['deps'].replace('504430639', '504430631')},
                        LINEAR | {'status': '0 4040 linear\n4041 1044536 linear'},
                        LINEAR | {'deps': LINEAR['deps'] + ' (0, 99)'}):
            with self.subTest(reading=reading), self.assertRaises(ValueError):
                dragonfly_luks1_mappers(reading, CRYPT, **FIXTURE)
        for reading in (CRYPT | {'deps': CRYPT['deps'].replace('(37,', '(8,')},
                        CRYPT | {'status': '0 1044536 linear'},
                        CRYPT | {'status': '0 1044536 crypt\n0 1 error'}):
            with self.subTest(reading=reading), self.assertRaises(ValueError):
                dragonfly_luks1_mappers(LINEAR, reading, **FIXTURE)
