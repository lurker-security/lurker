"""Fixed-clock controls for the shared Build and QA SSH retry policy."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest
from unittest.mock import Mock

from lurker_lab.common.transport.polling import poll
from lurker_lab.common.transport.ssh import RemoteCommandError, RemoteError, RemoteTimeout


class Clock:
    def __init__(self):
        self.time = 10.0
        self.delays = []

    def now(self):
        return self.time

    def sleep(self, seconds):
        self.delays.append(seconds)
        self.time += seconds


class PollTests(unittest.TestCase):
    def test_transport_backoff_resets_on_running_reply(self):
        clock = Clock()
        attempt = Mock(side_effect=[
            RemoteTimeout("launch reply lost"), RemoteError("status lost"),
            OSError("unreachable"), RemoteError(), RemoteError(), RemoteError(),
            (False, "running"), (False, "running"), OSError("copy interrupted"),
            (True, "verified"),
        ])
        self.assertEqual(poll(attempt, 1500, now=clock.now, sleep=clock.sleep), "verified")
        self.assertEqual(clock.delays, [30, 60, 120, 240, 300, 300, 60, 60, 30])
        self.assertEqual(attempt.call_count, 10)

    def test_deadline_includes_time_in_attempts_and_preserves_last_contact(self):
        clock = Clock()

        def attempt():
            clock.time += 2
            if clock.time == 12:
                return False, "running"
            raise RemoteError("disconnected")

        with self.assertRaises(TimeoutError) as caught:
            poll(attempt, 75.5, now=clock.now, sleep=clock.sleep)
        self.assertEqual(clock.delays, [60, 1.5])
        self.assertEqual(clock.time, 75.5)
        self.assertIn("attempts=2", str(caught.exception))
        self.assertIn("last contact=12.0", str(caught.exception))
        self.assertIn("last error=RemoteError: disconnected", str(caught.exception))

    def test_no_work_at_expired_deadline(self):
        clock = Clock()
        attempt = Mock()
        with self.assertRaisesRegex(TimeoutError, "attempts=0"):
            poll(attempt, clock.now(), now=clock.now, sleep=clock.sleep)
        attempt.assert_not_called()
        self.assertEqual(clock.delays, [])

    def test_attempt_consuming_remaining_budget_never_sleeps(self):
        clock = Clock()

        def attempt():
            clock.time += 5
            raise RemoteTimeout("no reply")

        with self.assertRaisesRegex(TimeoutError, "attempts=1, last contact=None"):
            poll(attempt, 15, now=clock.now, sleep=clock.sleep)
        self.assertEqual(clock.delays, [])

    def test_rejections_and_invalid_evidence_are_not_retried(self):
        for error in (RemoteCommandError("refused", 1), ValueError("wrong digest")):
            with self.subTest(error=error):
                clock = Clock()
                attempt = Mock(side_effect=error)
                with self.assertRaises(type(error)):
                    poll(attempt, 120, now=clock.now, sleep=clock.sleep)
                attempt.assert_called_once_with()
                self.assertEqual(clock.delays, [])

    def test_second_host_collects_while_first_is_unreachable(self):
        offline, online = Clock(), Clock()
        waiting, collected = Event(), Event()

        def wait_for_collection(delay):
            offline.sleep(delay)
            waiting.set()
            self.assertTrue(collected.wait(timeout=5))

        first = Mock(side_effect=[RemoteError(), RemoteError(), (True, "first")])
        second = Mock(side_effect=[(False, "running"), (True, "second")])
        with ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(poll, first, 120, now=offline.now, sleep=wait_for_collection)
            try:
                self.assertTrue(waiting.wait(timeout=5))
                self.assertEqual(poll(second, 120, now=online.now, sleep=online.sleep), "second")
                self.assertFalse(result.done())
            finally:
                collected.set()
            self.assertEqual(result.result(), "first")
        self.assertEqual(online.delays, [60])
        self.assertEqual(offline.delays, [30, 60])
