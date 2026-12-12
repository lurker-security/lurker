import json
import unittest

from lurker_lab.suites.macos_helper_events import HelperEvent, helper_phase_evidence, project_event


DESKTOP = '/private/app/Contents/MacOS/lurker-desktop'
HELPER = '/private/app/Contents/MacOS/lurker-helper'
PHASES = [('create', 10, 20), ('open-write', 30, 40)]


def process(path, pid, version):
    return {'executable': {'path': path}, 'audit_token': {'pid': pid, 'pidversion': version}}


class MacHelperEventTests(unittest.TestCase):
    def test_projection_keeps_process_facts_only(self):
        desktop = process(DESKTOP, 42, 7)
        target = process(HELPER, 43, 9) | {'parent_audit_token': desktop['audit_token']}
        record = {'schema_version': 1, 'mach_time': 11, 'process': desktop,
                  'event': {'exec': {'target': target, 'args': ['private'], 'env': ['private']}}}
        self.assertEqual(project_event(json.dumps(record).encode(), DESKTOP, HELPER), HelperEvent(11, (43, 9), (42, 7)))
        record['process'] = process(DESKTOP + '-other', 42, 7)
        with self.assertRaisesRegex(ValueError, '^unusable scoped Mac helper event$'):
            project_event(json.dumps(record).encode(), DESKTOP, HELPER)

    def test_invalid_raw_event_does_not_escape_in_an_error(self):
        with self.assertRaisesRegex(ValueError, '^unusable scoped Mac helper event$') as error:
            project_event(b'{private material', DESKTOP, HELPER)
        self.assertTrue(error.exception.__suppress_context__)

    def setUp(self):
        self.events = [HelperEvent(11, (43, 9), (42, 7)), HelperEvent(12, (43, 9), status=0),
                       HelperEvent(34, (43, 10), (42, 7)), HelperEvent(37, (43, 10), status=0),
                       HelperEvent(50, (42, 7), status=0, desktop_exit=True)]

    def test_reused_helper_pid_requires_a_separate_native_process_existence(self):
        self.assertEqual(helper_phase_evidence(self.events, 42, PHASES), {
            'phases': [{'name': 'create', 'executions': 1}, {'name': 'open-write', 'executions': 1}],
            'helper_processes_exited': 2,
        })
        self.events[3] = HelperEvent(37, (43, 9), status=0)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            helper_phase_evidence(self.events, 42, PHASES)

    def test_reused_desktop_pid_cannot_prove_helper_parent(self):
        self.events[0] = HelperEvent(11, (43, 9), (42, 4))
        with self.assertRaisesRegex(ValueError, 'different parent'):
            helper_phase_evidence(self.events, 42, PHASES)

    def test_missing_helper_exit_cannot_pass(self):
        del self.events[1]
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            helper_phase_evidence(self.events, 42, PHASES)

    def test_helper_execution_between_phases_cannot_satisfy_a_phase(self):
        self.events[0] = HelperEvent(21, (43, 9), (42, 7))
        self.events[1] = HelperEvent(22, (43, 9), status=0)
        with self.assertRaisesRegex(ValueError, 'execution count'):
            helper_phase_evidence(self.events, 42, PHASES)
