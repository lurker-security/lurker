from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.packages import gentoo_device_case as d06
from lurker_lab.suites.storage.mounted_payload import payload_actions


class GentooDeviceControls(unittest.TestCase):
    def test_portage_distfile_must_match_the_same_candidate(self):
        candidate = {'version': '0.1', 'observation': {'metadata': {'payload': 'sample'},
                                                       'distfile': {'sha256': 'a'*64}}}
        result = {'exit': 0}
        response = {'stage': 'installed', 'initial_restored': False,
                    'portage': {'atom': '=app-crypt/lurker-0.1::lurker-local',
                                'distfile': {'name': 'sample', 'sha256': 'b'*64}, 'use_flags': ['amd64']}}
        case = SimpleNamespace(retained=[], check=Mock())
        with patch.object(d06, 'native_action', return_value=(result, response, 0)):
            d06.verify_portage_installation(case, None, None, {'candidate': candidate})
        case.check.assert_any_call('portage-distfile-match', False)

    def test_confirmed_read_only_kernel_blocks_before_device_preparation(self):
        identity = SimpleNamespace(host_id='gentoo', system='Linux', uid=1401, boot='boot', machine='gentoo',
                                   release='release')
        owner = {name: getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine')}
        case = SimpleNamespace(recipe=d06.gentoo_device_recipe(), add_evidence=Mock(),
                               block=Mock(side_effect=RuntimeError('blocked')))
        module = {'sha256': 'a'*64, 'srcversion': 'DEADBEEF'}
        boot = {'options': {'CONFIG_UFS_FS_WRITE': 'n'}}
        proof = {'status': 'disabled', 'package': 'sys-kernel/gentoo-kernel-6.18.65'}
        with (
            patch.object(d06.os, 'getuid', return_value=identity.uid),
            patch.object(d06.os, 'geteuid', return_value=identity.uid),
            patch.object(d06, 'installed_candidate'),
            patch.object(d06, 'verify_portage_installation') as package,
            patch.object(d06, 'read_ufs_module', return_value={'ready': True, 'module': module}),
            patch.object(d06, 'ufs_boot_configuration', return_value=boot),
            patch.object(d06, 'gentoo_ufs_write_support', return_value=proof) as verify,
            patch.object(d06, 'UfsDeviceFixture') as fixture,
        ):
            state = {'package_transaction': {'kind': 'gentoo'}}
            with self.assertRaisesRegex(RuntimeError, 'blocked'):
                d06.gentoo_ufs1_device(case, None, identity, state, None, owner)
        package.assert_called_once()
        verify.assert_called_once_with(identity.release, module, boot)
        fixture.assert_not_called()
        case.add_evidence.assert_any_call('ufs-write-support', proof)
        case.block.assert_called_once_with('setup', {'capability': 'kernel.ufs-write-support',
                                                      'package': proof['package']})

    def test_original_device_reopens_for_each_payload_phase_before_retirement(self):
        identity = SimpleNamespace(host_id='gentoo', system='Linux', uid=1401, boot='boot', machine='gentoo',
                                   release='release', sudo='/usr/bin/sudo')
        owner = {name: getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine')}
        recipe = d06.gentoo_device_recipe()
        loop = {'loop': '/dev/loop7'}
        profile = {'sector_bytes': 512}
        mountpoint = '/owned/mnt'
        native = {'loop': loop, 'profile': profile, 'mount': {},
                  'ufs1': {'id': 'expected', 'device_path': '/dev/dm-7'}}
        fixture = Mock(identity=identity, claim={'mountpoint': mountpoint})
        fixture.observe.side_effect = lambda action, **_: {
            'prepare': {'loop': loop}, 'closed': {'loop': loop}, 'profile': {'profile': profile},
            'mounted': native, 'retire': {'release': {'kernel_loops': 0, 'process_references': 0}},
        }[action]
        with (
            TemporaryDirectory() as directory,
            patch.object(d06.os, 'getuid', return_value=identity.uid),
            patch.object(d06.os, 'geteuid', return_value=identity.uid),
            patch.object(d06, 'UfsDeviceFixture', return_value=fixture),
        ):
            case = SimpleNamespace(recipe=recipe, work=Path(directory), retained=[], cleanup=None,
                                   add_evidence=Mock(), command=Mock(), check=Mock(return_value=None))
            with (
                patch.object(d06, 'installed_candidate', side_effect=lambda *args: (
                    case.check('installed-artifact-match', True) or '/usr/lib/lurker/bin/lurker')),
                patch.object(d06, 'verify_portage_installation', side_effect=lambda *args: (
                    case.check('portage-distfile-match', True), case.check('portage-use-flags-bound', True))),
                patch.object(d06, 'read_ufs_module', return_value={'ready': True, 'module': {'sha256': 'a'*64,
                                                                                           'srcversion': 'DEADBEEF'}}),
                patch.object(d06, 'ufs_boot_configuration', return_value={}),
                patch.object(d06.shutil, 'which', return_value='/bin/true'),
                patch.object(d06, 'root_path'),
                patch.object(Path, 'is_char_device', return_value=True),
                patch.object(d06, 'allocation_capacity', return_value={'ready': True}),
                patch.object(d06, 'administrator_python', return_value='/usr/bin/python3.14'),
                patch.object(d06, 'prepare_storage_case_inputs', side_effect=lambda *args: (
                    case.check('pinned-inputs-match', True) or case.work)),
                patch.object(d06, 'load_payload_inputs', return_value={}),
                patch.object(d06, 'private_environment', return_value={}),
                patch.object(d06, 'capture_storage', return_value=(None, {'valid': True})),
                patch.object(d06, 'MountGuard'),
                patch.object(d06, 'run_payload_phase', side_effect=lambda guard, inputs, phase, journal: {
                    'actions': [{'id': action, 'status': 'PASS'} for action in payload_actions(phase)]}),
                patch.object(d06, 'installed_package_unchanged', return_value={'bytes_match': True, 'admin_owned': True}),
                patch.object(d06, 'cleanup_private_trees', return_value={'clean': True}),
            ):
                case.command.side_effect = lambda identifier, *args: case.check(identifier, 0)
                d06.gentoo_ufs1_device(case, None, identity, {'package_transaction': {'kind': 'gentoo'}}, None, owner)
            expected = [(assertion['id'], assertion['expected']) for assertion in recipe['assertions']]
            self.assertEqual([call.args for call in case.check.call_args_list], expected)
            self.assertEqual(case.cleanup, 'clean')
            self.assertEqual(fixture.observe.call_args_list[-1].args, ('retire',))
            for call in case.command.call_args_list:
                label, argv, *_ = call.args
                if label.startswith(('create', 'open')):
                    self.assertIn(loop['loop'], argv)
            self.assertEqual([call.args[0] for call in case.command.call_args_list],
                             ['create-exit', 'open-write-exit', 'close-write-exit', 'open-append-exit',
                              'close-append-exit', 'open-verify-exit', 'close-verify-exit'])
