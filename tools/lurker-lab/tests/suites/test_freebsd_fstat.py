"""Bounded read-only rescans never turn a partial native inventory into proof."""

import inspect
import unittest
from unittest.mock import Mock

from lurker_lab.suites.freebsd.freebsd_fstat import freebsd_fstat_empty


class FreeBSDFstatControls(unittest.TestCase):
    def result(self, **changes):
        return {'exit': 0, 'stdout': b'USER CMD PID FD MOUNT INUM MODE SZ|DV R/W NAME\n', 'stderr': b''} | changes

    def test_quiet_complete_scan_is_required_after_known_process_disappearance(self):
        partial = self.result(stderr=b'fstat: kinfo_getfile(): No such process\n')
        query = Mock(side_effect=[partial, partial, self.result()])
        self.assertEqual(freebsd_fstat_empty(['/owned/source', '/owned/mnt'], query), 3)
        self.assertEqual(query.call_args.args[0], ['/usr/bin/fstat', '-m', '/owned/source', '/owned/mnt'])

    def test_repeated_partial_inventory_stops_after_three_reads(self):
        query = Mock(return_value=self.result(stderr=b'fstat: kinfo_getfile(): No such process\n'))
        with self.assertRaises(ValueError): freebsd_fstat_empty(['/owned/source'], query)
        self.assertEqual(query.call_count, 3)

    def test_unknown_diagnostics_failure_or_malformed_inventory_is_not_retried(self):
        for changes in ({'stderr': b'fstat: permission denied\n'}, {'exit': 1}, {'exit': True},
                        {'stdout': b'USER CMD PID FD NAME\n'}, {'stdout': b''}, {'stderr': None},
                        {'stdout': b'\xff'}, {'stdout': 'not bytes'},
                        {'stderr': b'fstat: kinfo_getfile(): No such process\nother error\n'}):
            with self.subTest(changes=changes):
                query = Mock(return_value=self.result(**changes))
                with self.assertRaises(ValueError): freebsd_fstat_empty(['/owned/source'], query)
                query.assert_called_once()

    def test_live_reference_is_never_retried_even_with_a_known_warning(self):
        for fd in ('3', 'wd', 'mmap'):
            value = self.result(stderr=b'fstat: kinfo_getfile(): No such process\n')
            value['stdout'] += ('user command 123 ' + fd + ' reference\n').encode()
            query = Mock(return_value=value)
            with self.assertRaises(ValueError): freebsd_fstat_empty(['/owned/source'], query)
            query.assert_called_once()

    def test_self_contained_reader_works_in_protected_program(self):
        scope = {}
        exec(inspect.getsource(freebsd_fstat_empty), scope)
        query = Mock(return_value=self.result())
        self.assertEqual(scope['freebsd_fstat_empty'](['/owned/source'], query), 1)
