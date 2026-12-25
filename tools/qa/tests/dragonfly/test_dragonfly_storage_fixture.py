import ctypes
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.dragonfly import dragonfly_mount
from lurker_lab.suites.linux import linux_reboot_case
from lurker_lab.suites.dragonfly.dragonfly_storage_fixture import DRAGONFLY_FIXTURE_BASE, administrator_dragonfly_fixture_source
from lurker_lab.suites.dragonfly.dragonfly_storage_fixture import dragonfly_fixture_operation


class DragonFlyStorageFixtureTests(unittest.TestCase):
    def test_luks1_reloads_mapper_before_the_fixture_on_a_confirmed_later_boot(self):
        identity = SimpleNamespace(system='DragonFly', host_id='dragonflybsd', boot='second',
                                   sudo='/usr/local/bin/sudo')
        context = {'identity': identity, 'inputs': Mock(), 'state': {}, 'lock': {'boot': 'first'}, 'archive': 'inputs'}
        case = Mock(recipe=linux_reboot_case.dragonfly_reboot_recipe(), work=Path('/work'))
        case.operation.return_value = {'status': 'completed', 'exit': 0}
        case.retained = []
        environment = {}
        with (patch.object(linux_reboot_case, 'begin_storage_reboot_case', return_value=False),
              patch.object(linux_reboot_case, 'private_environment', return_value=environment),
              patch.object(linux_reboot_case, 'CliStorageFrontend'),
              patch.object(linux_reboot_case, 'prepare_storage_case_inputs', side_effect=RuntimeError('prepare reached'))):
            for history in (('first', 'unconfirmed'), ('first', 'second')):
                with self.subTest(history=history), self.assertRaisesRegex(RuntimeError, 'prepare reached'):
                    linux_reboot_case.dragonfly_reboot_case(case, context | {'confirmed_boot_history': history})
                if history[-1] != identity.boot:
                    case.operation.assert_not_called()
        case.operation.assert_called_once_with(
            'enable-dragonfly-mapper',
            [identity.sudo, '-n', '--', '/bin/sh', '-c', linux_reboot_case.LOAD_DRAGONFLY_MAPPER,
             'lurker-lab-dragonfly-mapper'],
            case.work, environment, timeout_seconds=60,
        )

    def test_held_mount_observer_rejects_a_replaced_directory(self):
        def native(_descriptor, buffer):
            offset = ctypes.addressof(buffer)
            ctypes.memmove(offset + 64, b'\x01' * 8, 8)
            ctypes.memmove(offset + 104, b'ufs', 3)
            ctypes.memmove(offset + 120, b'/assigned', 9)
            source = b'/dev/mapper/lurker_luks1_1_2_3'
            ctypes.memmove(offset + 218, source, len(source))
            return 0

        with (patch('platform.system', return_value='DragonFly'), patch('platform.machine', return_value='x86_64'),
              patch('os.geteuid', return_value=0), patch('ctypes.CDLL', return_value=Mock(fstatfs=Mock(side_effect=native))),
              patch.object(dragonfly_mount, 'open_mount_directory', side_effect=[20, 21]),
              patch.object(dragonfly_mount, 'mount_root_metadata', side_effect=lambda value: value),
              patch('os.fstat', side_effect=[{'inode': 1}, {'inode': 2}]), patch('os.close') as close):
            with self.assertRaisesRegex(ValueError, 'mounted directory changed'):
                dragonfly_mount.read_dragonfly_mount('/assigned')
            self.assertEqual([call.args for call in close.call_args_list], [(21,), (20,)])

    def test_native_authority_enforces_the_fixture_path_cap_and_fixed_actions(self):
        transaction = 'f' * 32
        for point in ('mnt', 'source/dup'):
            self.assertLess(len(f'{DRAGONFLY_FIXTURE_BASE}/{transaction}/{point}'.encode()), 80)
        source = administrator_dragonfly_fixture_source(configured_close=True)
        compile(source, 'DragonFly fixture authority', 'exec')
        with (patch('platform.system', return_value='DragonFly'), patch('platform.machine', return_value='x86_64'),
              patch('lurker_lab.suites.dragonfly.dragonfly_storage_fixture.guard_owner') as guard):
            original = {'schema': 1, 'lock': {}, 'transaction': transaction}
            for request in (original | {'action': 'detach'}, original | {'action': 'prepare', 'path': '/other'},
                            original | {'action': 'observe-payload'}, original | {'action': 'retire', 'transaction': '../other'}):
                with self.subTest(request=request), self.assertRaises(ValueError):
                    dragonfly_fixture_operation(request, configured_close=True)
            guard.assert_not_called()

    def test_native_authority_takes_cipher_from_frozen_program(self):
        source = administrator_dragonfly_fixture_source(profile_cipher='twofish')
        compile(source, 'DragonFly twofish fixture authority', 'exec')
        self.assertIn("PROFILE_CIPHER='twofish'", source)
        request = {'schema': 1, 'lock': {}, 'transaction': 'f' * 32, 'action': 'prepare'}
        with (patch('platform.system', return_value='DragonFly'), patch('platform.machine', return_value='x86_64'),
              patch('lurker_lab.suites.dragonfly.dragonfly_storage_fixture.guard_owner') as guard):
            for invalid, cipher in ((request | {'profile_cipher': 'aes'}, 'twofish'), (request, 'unknown')):
                with self.assertRaises(ValueError):
                    dragonfly_fixture_operation(invalid, configured_close=False, profile_cipher=cipher)
            with self.assertRaises(ValueError):
                dragonfly_fixture_operation(request, configured_close=True, profile_cipher='twofish')
            guard.assert_not_called()
