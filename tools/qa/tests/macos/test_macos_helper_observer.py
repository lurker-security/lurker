"""Simulate the native observer with no subprocess or kernel subscription."""

import os
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos.macos_helper_events import HelperEvent
from lurker_lab.suites.macos.macos_helper_observer import MacHelperObserver


class MacHelperObserverTest(unittest.TestCase):
    def setUp(self):
        self.observer = observer = MacHelperObserver.__new__(MacHelperObserver)
        observer.controller, observer.helper = '/python', '/private/test/lurker-helper'
        observer.mark = Mock(return_value=5)
        observer.terminal = Mock()
        observer.terminal.is_set.return_value = False
        observer.wait_for = Mock(side_effect=self.require)
        self.events = []

    def require(self, predicate, seconds):
        if not predicate(self.events):
            raise ValueError('missing event')

    def test_no_control_credit_until_both_original_events_arrive(self):
        begin = HelperEvent(9, (52, 3), (os.getpid(), 7))
        end = HelperEvent(10, (52, 3), status=0)
        with patch('lurker_lab.suites.macos.macos_helper_observer.subprocess.Popen') as launch:
            child = launch.return_value
            child.pid, child.wait.return_value = 52, 0
            self.events = [end, begin]
            self.assertEqual(self.observer.control({}), 52)
            self.assertEqual(launch.call_args.args[0], [self.observer.helper, 'capabilities'])
            for events in ([end], [begin], [begin, HelperEvent(10, (52, 7), status=0)],
                           [HelperEvent(9, (52, 3), (os.getpid() + 1, 7)), end]):
                self.events = events
                with self.assertRaisesRegex(ValueError, 'missing event'):
                    self.observer.control({})

    def test_next_action_waits_for_original_desktop_after_last_helper(self):
        self.events = [HelperEvent(9, (52, 3), (40, 1)), HelperEvent(11, (52, 3), status=0),
                       HelperEvent(10, (55, 3), (40, 1), refresh=True)]
        self.observer.terminal.wait.return_value = False
        self.observer.wait_action(40, 7)
        self.events.append(HelperEvent(12, (56, 4), (40, 1)))
        with self.assertRaisesRegex(ValueError, 'missing event'):
            self.observer.wait_action(40, 7)
        self.events.append(HelperEvent(13, (56, 4), status=0))
        self.observer.wait_action(40, 7)
        with self.assertRaisesRegex(ValueError, 'missing event'):
            self.observer.wait_action(43, 7)
