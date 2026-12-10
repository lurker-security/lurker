import unittest
from unittest.mock import patch

from lurker_lab.suites.dragonfly_plain_hammer2 import dragonfly_data_fsid
from lurker_lab.suites.dragonfly_storage_fixture import DRAGONFLY_FIXTURE_BASE, administrator_dragonfly_fixture_source
from lurker_lab.suites.dragonfly_storage_fixture import dragonfly_fixture_operation


class DragonFlyStorageFixtureTests(unittest.TestCase):
    def test_hammer2_formatter_selects_the_data_id(self):
        filesystem = 'dcb3c2f1-f444-11f1-8467-010000000000'
        data = 'PFS "DATA"\n    clid dcb3c2ab-f444-11f1-8467-010000000000\n    fsid ' + filesystem + '\n'
        local = data.replace('DATA', 'LOCAL').replace(filesystem, 'dcb3c17d-f444-11f1-8467-010000000000')
        self.assertEqual(dragonfly_data_fsid(local + data), filesystem)
        for invalid in (local, data + data, data.replace(filesystem, '00000000-0000-0000-0000-000000000000')):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                dragonfly_data_fsid(invalid)

    def test_native_authority_enforces_the_fixture_path_cap_and_fixed_actions(self):
        transaction = 'f' * 32
        self.assertLess(len(f'{DRAGONFLY_FIXTURE_BASE}/{transaction}/mnt'.encode()), 80)
        source = administrator_dragonfly_fixture_source(configured_close=True)
        compile(source, 'DragonFly fixture authority', 'exec')
        with (patch('platform.system', return_value='DragonFly'), patch('platform.machine', return_value='x86_64'),
              patch('lurker_lab.suites.dragonfly_storage_fixture.guard_owner') as guard):
            original = {'schema': 1, 'lock': {}, 'transaction': transaction}
            for request in (original | {'action': 'detach'}, original | {'action': 'prepare', 'path': '/other'},
                            original | {'action': 'observe-payload'}, original | {'action': 'retire', 'transaction': '../other'}):
                with self.subTest(request=request), self.assertRaises(ValueError):
                    dragonfly_fixture_operation(request, configured_close=True)
            guard.assert_not_called()
