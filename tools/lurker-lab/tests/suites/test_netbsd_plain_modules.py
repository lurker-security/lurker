"""NetBSD V02 module preparation must precede the storage inventory."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites import netbsd_plain_ffs as backing
from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.directory_preferences import DirectoryPreferences
from lurker_lab.suites.netbsd_preferences import NetBSDPreferences


class NetBSDPlainModuleTests(unittest.TestCase):
    def test_lifecycle_records_module_before_inventory_and_keeps_strict_comparison(self):
        for filesystem in ('zfs', 'hammer2', 'ufs2', 'ntfs', 'ext4'):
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
            for present, available in ((True, True), (False, True), (False, False)):
                with self.subTest(filesystem=filesystem, present=present, available=available):
                    commands = []

                    def query(journal, label, argv):
                        commands.append(argv)
                        loaded = present or (available and len(commands) == 3)
                        line = f'{filesystem} vfs filesys - 0 - -\n' if loaded else ''
                        listing = 'NAME CLASS SOURCE FLAG REFS SIZE REQUIRES\nffs vfs builtin - 0 - -\n'
                        return {'exit': 0, 'stderr': '', 'stdout': listing + line}

                    with (tempfile.TemporaryDirectory() as root,
                          patch.object(backing.platform, 'system', return_value='NetBSD'),
                          patch.object(backing.platform, 'machine', return_value='amd64'),
                          patch.object(backing, 'guard_owner', return_value=owner) as guard,
                          patch.object(backing, 'root_directory', return_value=Path(root)),
                          patch.object(backing, 'root_path', side_effect=Path),
                          patch.object(backing, 'netbsd_fixture_query', side_effect=query)):
                        result = backing.netbsd_plain_ffs_operation(request, filesystem=filesystem)
                    self.assertEqual(result['status'], 'ready' if available else 'blocked')
                    self.assertEqual(result['transaction'], request['transaction'])
                    self.assertGreaterEqual(guard.call_count, 2)
                    expected = [['/sbin/modstat']]
                    if not present:
                        expected.extend([['/sbin/modload', filesystem], ['/sbin/modstat']])
                    self.assertEqual(commands, expected)
