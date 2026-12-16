from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_references import linux_root_users, root_references


class IsolationReferenceControls(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.root = self.base / 'root'
        self.root.mkdir()
        self.proc = self.base / 'proc'
        self.proc.mkdir()

    def process(self, pid, root, birth='123'):
        entry = self.proc / str(pid)
        entry.mkdir()
        (entry / 'stat').write_text(str(pid) + ' (unrelated command) S ' + '0 '*18 + birth + '\n')
        if root is not None:
            (entry / 'root').symlink_to(root, target_is_directory=True)
        return entry

    def test_linux_matches_root_inode_even_without_executable_or_regular_descriptors(self):
        self.process(100, self.root)
        self.process(101, self.base)
        self.process(102, None)
        observed = linux_root_users(self.root, self.proc)
        self.assertEqual(observed, {'processes': [100], 'observed_processes': 2})

    def test_linux_empty_or_malformed_inventory_cannot_authorize_removal(self):
        with self.assertRaisesRegex(ValueError, 'absent or oversized'):
            linux_root_users(self.root, self.proc)
        entry = self.process(100, self.root)
        (entry / 'stat').write_text('100 (worker) incomplete\n')
        with self.assertRaisesRegex(ValueError, 'birth is malformed'):
            linux_root_users(self.root, self.proc)

    def test_linux_combines_root_users_and_file_users_instead_of_only_child_exit(self):
        with patch('platform.system', return_value='Linux'), \
                patch('lurker_lab.suites.file_crypto.isolation_references.linux_root_users', return_value={'processes': [21]}) as roots, \
                patch('lurker_lab.suites.file_crypto.isolation_references.linux_file_references', return_value={'processes': [22]}) as files:
            result = root_references(self.root, [str(self.root)], None, 'Linux')
        self.assertEqual(result['processes'], [21, 22])
        roots.assert_called_once_with(self.root)
        files.assert_called_once_with([str(self.root)])

    def test_all_bsd_root_vnode_users_are_combined_with_mapped_file_observation(self):
        observed = {'exit': 0, 'stderr': '', 'stdout':
                    'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
                    'user worker 23 root / 123 drwxr-xr-x 512 r /owned/root\n'}
        for system in ('FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'):
            with patch('platform.system', return_value=system), \
                    patch('lurker_lab.suites.file_crypto.isolation_references.bsd_file_references', return_value={'processes': [24]}) as first, \
                    patch('lurker_lab.suites.file_crypto.isolation_references.other_bsd_file_references', return_value={'processes': [25]}) as second:
                calls = []
                def query(argv):
                    calls.append(argv)
                    if system == 'DragonFly':
                        return {'exit': 0, 'stderr': '', 'stdout':
                            'USER CMD PID FD PATH INUM MODE SZ|DV R/W\n'
                            'root swapper 0 root / 1 drwxr-xr-x offset:0 r\n'
                            'user worker 23 root ' + str(self.root) + ' ' + str(self.root.stat().st_ino) + ' drwxr-xr-x offset:0 r\n'}
                    return observed
                result = root_references(self.root, [str(self.root)], query, system)
                expected = 24 if system in {'FreeBSD', 'DragonFly'} else 25
                self.assertEqual(result['processes'], [23, expected])
                self.assertEqual(calls, [['/usr/bin/fstat', '-m', '-w'] if system == 'DragonFly'
                                         else ['/usr/bin/fstat', str(self.root)]])
                self.assertEqual((first.call_count, second.call_count), (1, 0) if expected == 24 else (0, 1))

    def test_unknown_native_formats_and_missing_root_inventory_refuse_cleanup(self):
        with patch('platform.system', return_value='OpenBSD'):
            for observed in ({'exit': 0, 'stderr': '', 'stdout': 'unknown\n'},
                             {'exit': 1, 'stderr': '', 'stdout': ''}):
                with self.assertRaisesRegex(ValueError, 'vnode inventory'):
                    root_references(self.root, [str(self.root)], lambda _: observed, 'OpenBSD')
            with self.assertRaisesRegex(ValueError, 'omits its root'):
                root_references(self.root, [], None, 'OpenBSD')

    def test_dragonfly_requires_a_nonempty_global_inventory_and_the_original_root_inode(self):
        header = 'USER CMD PID FD PATH INUM MODE SZ|DV R/W\n'
        for output in ('USER CMD PID FD\n', header,
                       header + 'user worker 23 root ' + str(self.root) + ' 0 drwxr-xr-x offset:0 r\n'):
            with patch('platform.system', return_value='DragonFly'), self.assertRaises(ValueError):
                root_references(self.root, [str(self.root)], lambda _: {'exit': 0, 'stderr': '', 'stdout': output}, 'DragonFly')
