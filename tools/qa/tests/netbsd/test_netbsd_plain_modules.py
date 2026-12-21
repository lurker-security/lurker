"""NetBSD V02 module preparation must precede the storage inventory."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.netbsd import netbsd_plain_ffs as backing
from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.directories.directory_preferences import DirectoryPreferences
from lurker_lab.suites.netbsd.netbsd_preferences import NetBSDPreferences


class NetBSDPlainModuleTests(unittest.TestCase):
    def test_lifecycle_records_module_before_inventory_and_keeps_strict_comparison(self):
        for filesystem in backing.NETBSD_PLAIN_BACKINGS:
            with self.subTest(filesystem=filesystem):
                lifecycle = object.__new__(NetBSDPreferences)
                lifecycle.filesystem = filesystem
                events = []

                def enable(action, label):
                    events.append(action)
                    return {'status': 'ready', 'filesystem': filesystem}

                lifecycle.backing_action = enable
                with patch.object(DirectoryPreferences, 'run', side_effect=lambda: events.append('inventory')):
                    lifecycle.run()
                expected = ['enable-module', 'inventory'] if filesystem in {'zfs', 'hammer2'} else ['inventory']
                self.assertEqual(events, expected)
                self.assertFalse(lifecycle.storage_restored({'modules': []}, {'modules': ['solaris', 'zfs']}))

    def test_missing_module_blocks_before_fixture(self):
        lifecycle = object.__new__(NetBSDPreferences)
        lifecycle.filesystem = 'zfs'
        lifecycle.case = Mock()
        lifecycle.case.block.side_effect = CaseBlocked
        lifecycle.backing_action = Mock(return_value={'status': 'blocked', 'filesystem': 'zfs'})
        with patch.object(DirectoryPreferences, 'run') as run, self.assertRaises(CaseBlocked):
            lifecycle.run()
        run.assert_not_called()

    def test_module_admission_rechecks_load_and_never_attaches_a_vnode(self):
        owner = {'uid': 1001}
        request = {'schema': 1, 'lock': owner, 'transaction': '4' * 32, 'action': 'enable-module'}
        for filesystem in ('zfs', 'hammer2'):
            # Neither a successful exit alone nor a module seen after a failed load is sufficient.
            for present, available, load_exit in ((True, True, 0), (False, True, 0),
                                                  (False, False, 0), (False, True, 1), (False, False, 1)):
                with self.subTest(filesystem=filesystem, present=present, available=available, load_exit=load_exit):
                    commands = []

                    def query(journal, label, argv):
                        commands.append(argv)
                        if label == 'load':
                            return {'exit': load_exit, 'stderr': '', 'stdout': ''}
                        loaded = present or (available and label == 'after')
                        line = f'{filesystem} vfs filesys - 0 - -\n' if loaded else ''
                        listing = 'NAME CLASS SOURCE FLAG REFS SIZE REQUIRES\nffs vfs builtin - 0 - -\n'
                        return {'exit': 0, 'stderr': '', 'stdout': listing + line}

                    with (tempfile.TemporaryDirectory() as root,
                          patch.object(backing.platform, 'system', return_value='NetBSD'),
                          patch.object(backing.platform, 'machine', return_value='amd64'),
                          patch.object(backing.platform, 'release', return_value='12.3'),
                          patch.object(backing, 'guard_owner', return_value=owner) as guard,
                          patch.object(backing, 'root_directory', return_value=Path(root)),
                          patch.object(backing, 'root_path', side_effect=Path),
                          patch.object(backing, 'netbsd_fixture_query', side_effect=query)):
                        result = backing.netbsd_plain_ffs_operation(request, filesystem=filesystem)
                    self.assertEqual(result['status'], 'ready' if available and load_exit == 0 else 'blocked')
                    self.assertEqual(result['initially_loaded'], present)
                    self.assertEqual(result['transaction'], request['transaction'])
                    self.assertGreaterEqual(guard.call_count, 2)
                    expected = [['/sbin/modstat']]
                    if not present:
                        module = '/usr/pkg/lib/modules/amd64/12.3/hammer2.kmod' if filesystem == 'hammer2' else filesystem
                        expected.extend([['/sbin/modload', module], ['/sbin/modstat']])
                    self.assertEqual(commands, expected)

    def test_missing_hammer2_module_for_running_kernel_blocks_without_load(self):
        request = {'schema': 1, 'lock': {'uid': 1001}, 'transaction': '5' * 32, 'action': 'enable-module'}
        listing = 'NAME CLASS SOURCE FLAG REFS SIZE REQUIRES\nffs vfs builtin - 0 - -\n'
        with (tempfile.TemporaryDirectory() as root,
              patch.object(backing.platform, 'system', return_value='NetBSD'),
              patch.object(backing.platform, 'machine', return_value='amd64'),
              patch.object(backing.platform, 'release', return_value='12.3'),
              patch.object(backing, 'guard_owner', return_value=request['lock']),
              patch.object(backing, 'root_directory', return_value=Path(root)),
              patch.object(backing, 'root_path', side_effect=[Path('/sbin/modstat'), FileNotFoundError]) as paths,
              patch.object(backing, 'netbsd_fixture_query', return_value={'exit': 0, 'stderr': '', 'stdout': listing}) as query):
            result = backing.netbsd_plain_ffs_operation(request, filesystem='hammer2')
        self.assertEqual(result['status'], 'blocked')
        paths.assert_called_with('/usr/pkg/lib/modules/amd64/12.3/hammer2.kmod')
        query.assert_called_once()
        self.assertEqual(query.call_args.args[-1], ['/sbin/modstat'])
