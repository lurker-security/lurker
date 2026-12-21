"""Check release of a closed desktop file without a native process or mount."""

import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.bsd.bsd_case_recovery import verify_state
from lurker_lab.suites.openbsd import openbsd_desktop_recovery as recovery


class DesktopRelease(unittest.TestCase):
    def setUp(self):
        self.original = {
            'claim': {'transaction': 'a' * 32, 'image': '/case/image'},
            'state': {'status': 'closed', 'sequence': 6, 'next_phase': 2, 'pending_action': None,
                      'current_chain': None, 'release': dict(kernel_vnodes=0, kernel_softraid=0, process_references=0)},
        }
        self.run = self.enterContext(patch.object(recovery, 'run'))
        self.target = Mock(owner={'host_id': 'openbsd'})

    def record(self, **changes):
        return self.original | dict(state=self.original['state'] | changes)

    def test_past_deadline_requires_absent_processes(self):
        with patch('os.kill') as check, self.assertRaisesRegex(ValueError, 'in use'):
            verify_state(dict(pids=[13]))
        check.assert_called_once_with(13, 0)

    def test_only_an_identical_closed_file_can_retire(self):
        self.run.side_effect = [self.original, self.record(sequence=7), self.record(sequence=8, status='retired')]
        recovery.retire_desktop(self.target, 'python', self.original)
        self.assertEqual([call.args[3]['action'] for call in self.run.call_args_list],
                         ['inspect', 'verify-closed', 'retire'])

    def test_open_file_or_changed_owner_stops_at_inspection(self):
        for record in (self.record(status='open'), self.record(pending_action='retire'),
                       self.record(release=dict(process_references=1, kernel_vnodes=0, kernel_softraid=0)),
                       self.original | dict(claim={'transaction': 'other'})):
            self.run.reset_mock()
            self.run.return_value = record
            with self.assertRaises(ValueError):
                recovery.retire_desktop(self.target, 'python', self.original)
            self.run.assert_called_once()
