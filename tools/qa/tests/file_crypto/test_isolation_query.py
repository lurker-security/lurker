from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.bsd.bsd_processes import active_references
from lurker_lab.suites.file_crypto.isolation_startup import startup_query
from lurker_lab.common.checks.native_probe import NativeProbeTimeout


class IsolationQueryControls(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.journal = Path(directory.name)
        self.header = 'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n'
        self.failure = {'exit': 0, 'stdout': self.header,
                        'stderr': 'fstat: kinfo_getfile(): Cannot allocate memory\n'}
        self.success = {'exit': 0, 'stdout': self.header, 'stderr': ''}
        self.enterContext(patch('platform.system', return_value='FreeBSD'))
        self.sleep = self.enterContext(patch('time.sleep'))

    def probes(self, observations):
        pending = iter(observations)

        def probe(journal, label, argv, **kwargs):
            value = next(pending)
            if isinstance(value, BaseException):
                raise value
            root = journal / label
            root.mkdir()
            result = {'exit': value['exit']}
            for name in ('stdout', 'stderr'):
                path = root / name
                path.write_text(value[name])
                result[name] = {'path': str(path)}
            return result

        return self.enterContext(patch('lurker_lab.suites.file_crypto.isolation_startup.native_query', side_effect=probe))

    def test_transient_completed_inventory_preserves_failed_probe_before_success(self):
        probe = self.probes([self.failure, self.success])
        argv = ['/usr/bin/fstat', '-m', '/owned/root', '/owned/root/runtime']
        self.assertEqual(startup_query(self.journal)(argv), self.success)
        self.assertEqual([call.args[1] for call in probe.call_args_list], ['native-0', 'native-1'])
        self.assertTrue(all(call.args[2] == argv for call in probe.call_args_list))
        self.assertEqual((self.journal / 'native-0/stderr').read_text(), self.failure['stderr'])
        self.sleep.assert_called_once_with(0.05)

    def test_root_inventory_uses_the_same_bounded_read_only_retry(self):
        probe = self.probes([self.failure, self.success])
        self.assertEqual(startup_query(self.journal)(['/usr/bin/fstat', '/owned/root']), self.success)
        self.assertEqual(probe.call_count, 2)

    def test_persistent_failure_returns_original_diagnostic_after_three_terminal_probes(self):
        probe = self.probes([self.failure] * 3)
        query = startup_query(self.journal)

        def inventory(argv):
            if argv[0] == '/bin/ps':
                return {'exit': 0, 'stdout': '21 /bin/sh\n', 'stderr': ''}
            return query(argv)

        with self.assertRaisesRegex(ValueError, 'mapped-file inventory is unavailable'):
            active_references([str(self.journal)], inventory)
        self.assertEqual(probe.call_count, 3)
        self.assertEqual(len(list(self.journal.glob('native-*'))), 3)
        self.assertEqual((self.journal / 'native-2/stderr').read_text(), self.failure['stderr'])
        self.assertEqual(self.sleep.call_count, 2)

    def test_unknown_diagnostic_exit_or_header_is_not_retried(self):
        for value in (self.failure | {'stderr': self.failure['stderr'] + 'another warning\n'},
                      self.failure | {'exit': 1}, self.failure | {'stdout': 'UNKNOWN HEADER\n'}):
            with self.subTest(value=value):
                probe = self.probes([value])
                self.assertEqual(startup_query(self.journal)(['/usr/bin/fstat', '/owned/root']), value)
                probe.assert_called_once()
        self.sleep.assert_not_called()

    def test_other_os_command_or_unfiltered_inventory_is_not_retried(self):
        for system, argv in (('NetBSD', ['/usr/bin/fstat', '/owned/root']),
                             ('FreeBSD', ['/bin/ps', '-ax']),
                             ('FreeBSD', ['/usr/bin/fstat']),
                             ('FreeBSD', ['/usr/bin/fstat', '-m', '-w'])):
            with self.subTest(system=system, argv=argv), patch('platform.system', return_value=system):
                probe = self.probes([self.failure])
                self.assertEqual(startup_query(self.journal)(argv), self.failure)
                probe.assert_called_once()
        self.sleep.assert_not_called()

    def test_live_or_uncertain_probe_is_never_restarted(self):
        for error in (NativeProbeTimeout({'pid': 123, 'signature': 'original birth'}),
                      ValueError('inspection identity unavailable')):
            with self.subTest(error=type(error).__name__):
                probe = self.probes([error])
                with self.assertRaises(type(error)):
                    startup_query(self.journal)(['/usr/bin/fstat', '/owned/root'])
                probe.assert_called_once()
        self.sleep.assert_not_called()
