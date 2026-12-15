import json
import os
import time
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos import macos_desktop_probe as probe


class MacDesktopProbeTests(unittest.TestCase):
    def test_only_exact_successful_native_control_exit_is_accepted(self):
        record = {'schema_version': 1, 'mach_time': 33, 'process': {
            'executable': {'path': '/usr/bin/true'}, 'audit_token': {'pid': 51, 'pidversion': 3}},
            'event': {'exit': {'stat': 0}}}
        for pid, status, expected in [(51, 0, True), (52, 0, False), (51, 1, False)]:
            record['event']['exit']['stat'] = status
            reader, writer = os.pipe()
            with os.fdopen(writer, 'w') as stream:
                print(json.dumps(record), file=stream)
            with os.fdopen(reader, 'rb') as stream:
                self.assertEqual(probe.observed_exit(stream, pid, time.monotonic()), expected)

    def test_probe_reports_individual_approvals_without_requesting_them(self):
        server = Mock()
        server.readiness.return_value = 'console-locked'
        server.trusted.return_value = server.post_approved.return_value = True
        server.listen_approved.return_value = False
        with patch.object(probe, 'observer_ready', side_effect=OSError), patch.object(probe.subprocess, 'run') as run:
            run.return_value.returncode = 0
            value = probe.capabilities(server)
        self.assertEqual(value, {'login_uid': os.getuid(), 'gui_domain': True, 'session_problem': 'console-locked',
                                 'accessibility': True, 'post_events': True, 'input_monitoring': False,
                                 'sudo_eslogger_control_exit': False})

    def test_missing_observer_closes_without_starting_control(self):
        with patch.object(probe.time, 'sleep'), patch.object(probe.subprocess, 'Popen') as start:
            observer = start.return_value.__enter__.return_value
            observer.poll.return_value = 1
            self.assertFalse(probe.observer_ready())
        start.assert_called_once()
        self.assertEqual(start.call_args.args[0][-4:], ['/usr/bin/eslogger', '--select', '/usr/bin/true', 'exit'])
        observer.terminate.assert_not_called()
        observer.wait.assert_called_once()
