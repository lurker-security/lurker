import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd.netbsd_processes import active_references, cryfs_process_snapshot


class NetbsdProcessControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name)/'inert-library'
        self.path.write_bytes(b'inert mapped file')
        info = self.path.stat()
        self.device, self.inode = f'{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}', info.st_ino
        self.lines = '0 DKl Sun Dec 6 12:22:45 2026 [system]\n123 S Mon Dec 7 16:00:00 2026 independent-process\n'
        self.mapping = f'000000000030e000-000000000030f000 r--p 0000000000000000 {self.device} {self.inode} /unreliable/cache-name\n'
        self.header = 'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
        self.commands = []

    def query(self, argv):
        self.commands.append(argv)
        output = self.lines
        if argv[0] == '/usr/bin/pmap':
            output = self.mapping
        elif argv[0] == '/usr/bin/fstat':
            output = self.header
        elif argv[1] == '-p':
            output = '\n'.join(row for row in self.lines.splitlines() if row.startswith(argv[2]+' '))+'\n'
        return {'exit': 0, 'stdout': output, 'stderr': ''}

    def observe(self, query=None):
        with patch('platform.system', return_value='NetBSD'):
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
        self.lines = self.lines.replace('independent-process', '/usr/pkg/bin/lurker')
        self.assertEqual(self.observe()['processes'], [123, 456])

    def test_failed_unknown_or_empty_live_mapping_fails_closed(self):
        for output in ('', 'unknown mapping format\n'):
            self.mapping = output
            with self.subTest(output=output), self.assertRaises(ValueError):
                self.observe()
        def failed(argv):
            return {'exit': 1, 'stdout': '', 'stderr': 'not permitted'} if argv[0] == '/usr/bin/pmap' else self.query(argv)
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

    def test_cryfs_snapshot_accepts_only_its_own_completed_ps_without_a_start_time(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'ps'
            def operation(*args, **kwargs):
                return dict(log=str(log), process=dict(pid=12893), status='completed', exit=0)
            def observe():
                return cryfs_process_snapshot(operation, SimpleNamespace(retained=[]),
                                              SimpleNamespace(source=directory), {}, 'before')
            active = '12812 Fri Dec 25 10:16:08 2026 /usr/pkg/bin/cryfs\n'
            log.write_text(active + '12893 - /bin/ps \n')
            self.assertEqual(observe(), {'12812': 'Fri Dec 25 10:16:08 2026'})
            for output in ('', active + active, '12894 - /bin/ps', '12893 - /usr/pkg/bin/cryfs'):
                log.write_text(output)
                with self.assertRaises(ValueError):
                    observe()

    def test_snapshot_ps_placeholder_requires_a_terminal_recheck(self):
        self.lines += '12893 R                           - /bin/ps \n'

        def departed(argv):
            if argv[:3] == ['/bin/ps', '-p', '12893']:
                return {'exit': 1, 'stdout': '', 'stderr': ''}
            return self.query(argv)

        result = self.observe(departed)
        self.assertEqual(result['retired_processes'], 1)
        self.assertEqual(result['processes'], [123])
        self.assertNotIn(['/usr/bin/pmap', '-l', '-v', '12893'], self.commands)
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            self.observe()

    def test_unknown_fstat_header_and_payload_replacement_fail_closed(self):
        self.header = 'unknown native header\n'
        with self.assertRaises(ValueError):
            self.observe()
        self.header = 'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
        def replaced(argv):
            result = self.query(argv)
            if argv[0] == '/usr/bin/fstat':
                self.path.write_bytes(b'changed bytes')
            return result
        with self.assertRaisesRegex(ValueError, 'payload identity changed'):
            self.observe(replaced)

    def test_unsafe_paths_or_wrong_platform_fail_before_native_inspection(self):
        for path in ('relative', '/tmp/../unbound', '/tmp/ambiguous name'):
            with self.subTest(path=path), patch('platform.system', return_value='NetBSD'), self.assertRaises(ValueError):
                active_references([path], lambda argv: self.fail('native query was not expected'))
        with patch('platform.system', return_value='Linux'), self.assertRaises(ValueError):
            active_references([], lambda argv: self.fail('native query was not expected'))
