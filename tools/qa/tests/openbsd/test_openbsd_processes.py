import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from lurker_lab.suites.openbsd.openbsd_processes import active_references, refusal_with_terminal_warning


class OpenbsdProcessControls(unittest.TestCase):
    def test_only_the_exact_terminal_warning_can_follow_a_known_refusal(self):
        argv = ['/usr/local/bin/sudo', '-n', '--', '/usr/local/bin/lurker', 'create']
        diagnostic = {'existing-destination': 'File exists'}
        warning = b'sudo: unable to restore terminal settings: Inappropriate ioctl for device\r\n'
        refusal = b'File exists (os error 17)\r\n'
        data = refusal + warning
        self.assertTrue(refusal_with_terminal_warning(argv, data, diagnostic))
        for bad in (warning, warning + refusal, data.rstrip(), data + warning, data + b'Password: ',
                    b'[sudo] ' + data, b'Passphrase: ' + data, b'\x1b[32m' + data,
                    refusal + b'sudo: a password is required\r\n', b'Other error\r\n' + warning):
            with self.subTest(data=bad):
                self.assertFalse(refusal_with_terminal_warning(argv, bad, diagnostic))
        self.assertFalse(refusal_with_terminal_warning(argv, data, {}))
        self.assertFalse(refusal_with_terminal_warning(argv, data, diagnostic | {'other': 'not present'}))
        self.assertFalse(refusal_with_terminal_warning(argv[1:], data, diagnostic))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name)/'inert-library'
        self.path.write_bytes(b'inert mapped file')
        info = self.path.stat()
        self.device, self.inode = f'{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}', info.st_ino
        self.lines = '0 DKl Sun Dec 6 12:22:45 2026 [system]\n123 S Mon Dec 7 16:00:00 2026 independent-process\n'
        self.mapping = f'0x000000000030e000 0x000000000030f000 r---Ip 0000000000000000 {self.device} {self.inode} /unreliable/cache-name\n'
        self.header = 'USER CMD PID FD MOUNT INUM MODE R/W SZ|DV NAME\n'
        self.commands = []

    def query(self, argv):
        self.commands.append(argv)
        output = self.lines
        if argv[0] == '/usr/sbin/procmap':
            output = self.mapping
        elif argv[0] == '/usr/bin/fstat':
            output = self.header
        elif argv[1] == '-p':
            output = '\n'.join(row for row in self.lines.splitlines() if row.startswith(argv[2]+' '))+'\n'
        return {'exit': 0, 'stdout': output, 'stderr': ''}

    def observe(self, query=None):
        with patch('platform.system', return_value='OpenBSD'):
            return active_references([str(self.path)], query or self.query)

    def test_mapping_is_found_by_device_and_inode_without_relying_on_cached_path(self):
        result = self.observe()
        self.assertEqual(result['processes'], [123])
        self.assertEqual(result['mapped_processes'], 1)
        self.assertEqual(result['file_probes'], 1)
        self.assertEqual(self.commands[-1], ['/usr/bin/fstat', str(self.path)])

    def test_unrelated_mapping_and_no_open_descriptor_produce_no_busy_owner(self):
        self.mapping = self.mapping.replace(str(self.inode)+' ', str(self.inode+1)+' ')
        self.assertEqual(self.observe()['processes'], [])

    def test_open_descriptor_or_product_process_is_still_busy_without_a_matching_map(self):
        self.mapping = self.mapping.replace(str(self.inode)+' ', '0 ')
        self.header += f'root independent 456 4 / {self.inode} -rw-r--r-- 17 r {self.path}\n'
        self.lines = self.lines.replace('independent-process', '/usr/local/bin/lurker')
        self.assertEqual(self.observe()['processes'], [123, 456])

    def test_fixture_observation_allows_an_idle_desktop_but_still_checks_every_native_map(self):
        self.lines = self.lines.replace('independent-process', '/usr/local/bin/lurker-desktop')
        with patch('platform.system', return_value='OpenBSD'):
            self.assertEqual(bsd_active_references([str(self.path)], self.query, 'OpenBSD',
                                                   product_wide=False)['processes'], [123])
            self.mapping = self.mapping.replace(str(self.inode)+' ', '0 ')
            self.assertEqual(bsd_active_references([str(self.path)], self.query, 'OpenBSD',
                                                   product_wide=False)['processes'], [])
        self.assertEqual(self.observe()['processes'], [123])

    def test_failed_unknown_or_empty_live_mapping_fails_closed(self):
        for output in ('', 'unknown mapping format\n'):
            self.mapping = output
            with self.subTest(output=output), self.assertRaises(ValueError):
                self.observe()
        def failed(argv):
            return {'exit': 1, 'stdout': '', 'stderr': 'not permitted'} if argv[0] == '/usr/sbin/procmap' else self.query(argv)
        with self.assertRaises(ValueError):
            self.observe(failed)

    def test_terminated_process_can_retire_but_pid_reuse_cannot_be_ignored(self):
        def vanished(argv):
            if argv[:2] == ['/bin/ps', '-p']:
                return {'exit': 1, 'stdout': '', 'stderr': ''}
            return self.query(argv)
        result = self.observe(vanished)
        self.assertEqual(result['retired_processes'], 1)
        self.assertEqual(result['processes'], [])
        def reused(argv):
            result = self.query(argv)
            if argv[:2] == ['/bin/ps', '-p']:
                result['stdout'] = result['stdout'].replace('16:00:00', '16:01:00')
            return result
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            self.observe(reused)

    def test_unknown_fstat_header_and_payload_replacement_fail_closed(self):
        self.header = 'unknown native header\n'
        with self.assertRaises(ValueError):
            self.observe()
        self.header = 'USER CMD PID FD MOUNT INUM MODE R/W SZ|DV NAME\n'
        def replaced(argv):
            result = self.query(argv)
            if argv[0] == '/usr/bin/fstat':
                self.path.write_bytes(b'changed bytes')
            return result
        with self.assertRaisesRegex(ValueError, 'payload identity changed'):
            self.observe(replaced)

    def test_short_openbsd_zombie_does_not_hide_a_live_mapping(self):
        self.lines += '20391 Z - python3.14\n'
        self.assertEqual(self.observe()['processes'], [123])
        for row in ('20391 S - python3.14', '20391 Z -', '20391 Z unknown python3.14'):
            with self.subTest(row=row), patch.object(self, 'lines', row + '\n'), self.assertRaises(ValueError):
                self.observe()

    def test_netbsd_only_accepts_the_short_process_row_after_exit(self):
        self.header = 'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
        self.lines += '9149 Z - (ps)\n'

        def query(argv):
            if argv[0] == '/usr/bin/pmap':
                self.assertEqual(argv[-1], '123')
                return {'exit': 0, 'stdout': f'000030e000-000030f000 r--p 0000000000 {self.device} {self.inode}\n',
                        'stderr': ''}
            return self.query(argv)

        with patch('platform.system', return_value='NetBSD'):
            result = bsd_active_references([str(self.path)], query, 'NetBSD', product_wide=False)
            self.assertEqual((result['observed_processes'], result['processes']), (3, [123]))
            self.lines = self.lines.replace('9149 Z', '9149 S')
            with self.assertRaisesRegex(ValueError, 'unknown format'):
                bsd_active_references([str(self.path)], query, 'NetBSD', product_wide=False)

    def test_netbsd_short_running_row_needs_a_confirmed_exit(self):
        self.header = 'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
        self.lines = '0 DKl Sun Dec 6 12:22:45 2026 [system]\n123 R - (python3.14)\n'
        exited = {'exit': 1, 'stdout': '', 'stderr': ''}
        short = {'exit': 0, 'stdout': '123 R - (python3.14)\n', 'stderr': ''}
        live = {'exit': 0, 'stdout': '123 R Sun Dec 6 12:22:45 2026 python3.14\n', 'stderr': ''}

        def query(argv):
            if argv[:2] == ['/bin/ps', '-p']:
                self.assertEqual(argv[2], '123')
                return next(snapshots)
            self.assertNotEqual(argv[0], '/usr/bin/pmap')
            return self.query(argv)

        with patch('platform.system', return_value='NetBSD'):
            snapshots = iter((short, exited))
            result = bsd_active_references([str(self.path)], query, 'NetBSD', product_wide=False)
            self.assertEqual((result['retired_processes'], result['processes']), (1, []))
            for current in (short, live):
                snapshots = iter((short, current))
                with self.assertRaisesRegex(ValueError, 'identity changed'):
                    bsd_active_references([str(self.path)], query, 'NetBSD', product_wide=False)

    def test_netbsd_rechecks_a_process_that_is_still_exiting(self):
        self.header = 'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
        exited = {'exit': 1, 'stdout': '', 'stderr': ''}
        exiting = {'exit': 0, 'stdout': '123 DE - (independent-process)\n', 'stderr': ''}

        def query(argv):
            if argv[0] == '/usr/bin/pmap':
                return exited
            if argv[:2] == ['/bin/ps', '-p']:
                return next(snapshots)
            return self.query(argv)

        with patch('platform.system', return_value='NetBSD'):
            snapshots = iter((exiting, exited))
            result = bsd_active_references([str(self.path)], query, 'NetBSD', product_wide=False)
            self.assertEqual((result['retired_processes'], result['processes']), (1, []))
            snapshots = iter((exiting, exiting))
            with self.assertRaisesRegex(ValueError, 'identity changed'):
                bsd_active_references([str(self.path)], query, 'NetBSD', product_wide=False)

    def test_unsafe_paths_or_wrong_platform_fail_before_native_inspection(self):
        for path in ('relative', '/tmp/../unbound', '/tmp/ambiguous name'):
            with self.subTest(path=path), patch('platform.system', return_value='OpenBSD'), self.assertRaises(ValueError):
                active_references([path], lambda argv: self.fail('native query was not expected'))
        with patch('platform.system', return_value='Linux'), self.assertRaises(ValueError):
            active_references([], lambda argv: self.fail('native query was not expected'))
