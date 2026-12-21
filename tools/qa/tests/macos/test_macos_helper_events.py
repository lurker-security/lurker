import json
import unittest

from lurker_lab.suites.macos.macos_helper_events import HelperEvent, helper_phase_evidence, project_event, refusal_evidence


DESKTOP = '/private/app/Contents/MacOS/lurker-desktop'
HELPER = '/private/app/Contents/MacOS/lurker-helper'
PHASES = [('create', 10, 20), ('open-write', 30, 40)]


def process(path, pid, version):
    return {'executable': {'path': path}, 'audit_token': {'pid': pid, 'pidversion': version}}


class MacHelperEventTests(unittest.TestCase):
    def test_cleanup_accepts_no_action_only_after_the_original_desktop_exits(self):
        from lurker_lab.suites.macos.macos_helper_events import closed_helpers
        end = HelperEvent(30, (42, 2), status=0, desktop_exit=True)
        self.assertEqual(closed_helpers([end], 42), (end, {}, {}))
        with self.assertRaises(ValueError):
            helper_phase_evidence([end], 42, [])
        for events in ([], [HelperEvent(10, (43, 1), (42, 2)), end]):
            with self.assertRaises(ValueError):
                closed_helpers(events, 42)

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

    def test_refresh_requires_original_desktop_query_after_last_helper_exit(self):
        queries = [HelperEvent(at, (at, 3), (42, 7), refresh=True) for at in (5, 13, 38)]
        proof = helper_phase_evidence(queries + self.events, 42, PHASES, refresh=True)
        self.assertEqual(proof['helper_processes_exited'], 2)
        for last in (HelperEvent(38, (38, 3), (42, 5), refresh=True),
                     HelperEvent(36, (36, 3), (42, 7), refresh=True)):
            with self.assertRaisesRegex(ValueError, 'did not refresh'):
                helper_phase_evidence(queries[:2] + [last] + self.events, 42, PHASES, refresh=True)

    def test_extra_complete_execution_between_valid_phases_fails(self):
        extra = [HelperEvent(22, (43, 12), (42, 7)), HelperEvent(23, (43, 12), status=0)]
        with self.assertRaisesRegex(ValueError, 'outside'):
            helper_phase_evidence(self.events + extra, 42, PHASES)

    def test_only_desktop_hdiutil_exec_is_a_volume_query(self):
        desktop = process(DESKTOP, 42, 7)
        target = process('/usr/bin/hdiutil', 43, 9) | {'parent_audit_token': desktop['audit_token']}
        record = {'schema_version': 1, 'mach_time': 11, 'process': desktop, 'event': {'exec': {'target': target}}}
        self.assertTrue(project_event(json.dumps(record).encode(), DESKTOP, HELPER).refresh)
        record['process'] = process(HELPER, 41, 7)
        self.assertIsNone(project_event(json.dumps(record).encode(), DESKTOP, HELPER))

    def test_refusal_needs_exact_controls_bracketing_original_session(self):
        control = (51, 3)
        events = [HelperEvent(1, (22, 2), control), HelperEvent(2, (22, 2), status=0),
                  HelperEvent(3, (23, 5), (42, 7), refresh=True), self.events[-1],
                  HelperEvent(51, (24, 5), control), HelperEvent(52, (24, 5), status=0)]
        proof = refusal_evidence(events, 42, 51, (22, 24))
        self.assertEqual(proof['desktop_helper_executions'], 0)
        wrong = HelperEvent(51, (24, 5), (51, 4))
        for rejected in (events[1:], events + self.events[:2], events[:4] + [wrong, events[-1]],
                         events[:2] + [HelperEvent(3, (23, 5), (45, 7), refresh=True)] + events[3:], events[:-1] + [HelperEvent(52, (24, 4), status=0)]):
            with self.assertRaises(ValueError):
                refusal_evidence(rejected, 42, 51, (22, 24))
