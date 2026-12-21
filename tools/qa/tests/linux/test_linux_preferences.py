from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.directories.directory_preferences import directory_runtime, login_preferences
from lurker_lab.suites.linux.linux_preferences import OPERATION
from lurker_lab.suites.storage.mounted_preferences import preferences_expected
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_scope import preferences_scope_keys
from lurker_lab.suites.worker import required_capabilities, required_tools


class LinuxPreferencesTests(unittest.TestCase):
    def test_private_cli_uses_the_temporary_session_root_only_without_the_system_root(self):
        with (patch('platform.system', return_value='Linux'), patch('os.getuid', return_value=1001),
              patch('os.path.lexists', side_effect=[True, False]) as present):
            self.assertEqual(directory_runtime(), Path('/run/lurker-run/1001/folders'))
            self.assertEqual(directory_runtime(), Path('/tmp/lurker/1001/lurker-run/folders'))
            present.assert_called_with(Path('/run/lurker-run'))

    def test_selects_every_declared_linux_route_with_installed_candidate_and_native_capabilities(self):
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64,
                                            {host: supported_operations(host) for host in LINUX},
                                            suite='linux-preferences')
        routes = [row for row in rows if row['id'] == 'R02']
        self.assertEqual({row['key'] for row in routes}, {key for host in LINUX for key in preferences_scope_keys(host)})
        self.assertEqual(len(routes), 18)
        for row in routes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], OPERATION)
            self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'kernel.module.btrfs'})
            self.assertEqual(required_tools(recipe), {'python'})
            self.assertEqual(row['requires'][0].split('/')[:2], [row['host'], 'B05'])

    def test_worker_runs_only_on_the_exact_writable_case_mount(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        mount = {'mountpoint': str(work / 'payload/mount'), 'system': 'Linux', 'filesystem': 'fuse.cryfs', 'readonly': False}
        request = {'schema': 1, 'phase': 'second', 'mount': mount, 'work': str(work)}
        payload = preferences_expected('second')
        with (patch('platform.system', return_value='Linux'), patch('os.getuid', return_value=1001),
              patch('os.geteuid', return_value=1001), patch('lurker_lab.suites.directories.directory_preferences.MountGuard') as guard,
              patch('lurker_lab.suites.directories.directory_preferences.run_preferences_phase', return_value=payload) as workload):
            for changes in ({'readonly': True}, {'mountpoint': str(work / 'other')}, {'filesystem': 'fusectl'}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    login_preferences(request | {'mount': mount | changes})
            workload.assert_not_called()
            self.assertEqual(login_preferences(request)['records'], payload)
            guard.assert_called_once_with(mount['mountpoint'], mount, 1001)
            workload.assert_called_once_with(guard.return_value.__enter__.return_value, 'second')

    def test_freebsd_login_worker_requires_its_compiled_descriptor_probe(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        mount = {'mountpoint': str(work / 'payload/mount'), 'system': 'FreeBSD', 'filesystem': 'fusefs.cryfs', 'readonly': False}
        request = {'schema': 1, 'phase': 'first', 'mount': mount, 'work': str(work), 'backend': 'cryfs'}
        expected = preferences_expected('first')
        with (patch('platform.system', return_value='FreeBSD'), patch('os.getuid', return_value=1001),
              patch('os.geteuid', return_value=1001), patch('lurker_lab.suites.directories.directory_preferences.MountGuard') as guard,
              patch('lurker_lab.suites.directories.directory_preferences.NativeMountProbe') as native,
              patch('lurker_lab.suites.directories.directory_preferences.run_preferences_phase', return_value=expected)):
            with self.assertRaises(ValueError):
                login_preferences(request)
            probe = {'system': 'FreeBSD'}
            with self.assertRaises(ValueError):
                login_preferences(request | {'compiled': probe, 'backend': 'gocryptfs'})
            self.assertEqual(login_preferences(request | {'compiled': probe})['records'], expected)
            native.assert_called_once_with(probe)
            guard.assert_called_once_with(mount['mountpoint'], mount, 1001, probe=native.return_value)
