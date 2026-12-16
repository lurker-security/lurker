from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.planning.capacity_settling import capacity_after_retirement


class CapacitySettlingTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 9, tzinfo=timezone.utc)
        self.elapsed = 0
        self.enterContext(patch('lurker_lab.suites.planning.capacity_settling.utc_now', return_value=self.now))
        self.enterContext(patch('lurker_lab.suites.planning.capacity_settling.time.monotonic', side_effect=lambda: self.elapsed))
        self.sleep = self.enterContext(patch('lurker_lab.suites.planning.capacity_settling.time.sleep', side_effect=self.advance))
        self.retired = {'schema': 1, 'clean': True, 'status': 'removed'}
        self.deadline = (self.now + timedelta(minutes=1)).isoformat().replace('+00:00', 'Z')
        self.blocked = {'ready': False, 'admission_enforced': True, 'required_bytes': 100, 'free_bytes': 90}
        self.ready = self.blocked | {'ready': True, 'free_bytes': 100}

    def advance(self, delay):
        self.elapsed += delay

    def test_delayed_reclamation_keeps_the_original_failed_observation_and_budget(self):
        observe = Mock(side_effect=[self.blocked, self.blocked, self.ready])
        value = capacity_after_retirement(observe, self.retired, self.deadline)
        self.assertTrue(value['ready'])
        self.assertEqual(value['required_bytes'], 100)
        self.assertEqual(value['reclamation']['observations'], [self.blocked, self.blocked, self.ready])
        self.assertEqual(self.elapsed, 2)
        self.assertNotIn('reclamation', self.ready)

    def test_persistent_low_space_still_blocks_after_ten_seconds(self):
        observe = Mock(return_value=self.blocked)
        value = capacity_after_retirement(observe, self.retired, self.deadline)
        self.assertFalse(value['ready'])
        self.assertEqual(self.elapsed, 10)
        self.assertEqual(observe.call_count, 11)
        self.assertEqual(value['free_bytes'], 90)

    def test_failed_absent_or_unproven_removal_cannot_start_a_recheck(self):
        for retirement in (None, {}, {'clean': True, 'status': 'absent'},
                           {'clean': False, 'status': 'removed'}, {'clean': 1, 'status': 'removed'}):
            with self.subTest(retirement=retirement):
                observe = Mock(return_value=self.blocked)
                self.assertIs(capacity_after_retirement(observe, retirement, self.deadline), self.blocked)
                observe.assert_called_once_with()
        self.sleep.assert_not_called()

    def test_ready_capacity_does_not_wait_or_remeasure(self):
        observe = Mock(return_value=self.ready)
        self.assertIs(capacity_after_retirement(observe, self.retired, self.deadline), self.ready)
        observe.assert_called_once_with()
        self.sleep.assert_not_called()

    def test_round_deadline_limits_or_prevents_the_wait(self):
        for seconds in (0, 0.5):
            with self.subTest(seconds=seconds):
                self.elapsed = 0
                deadline = (self.now + timedelta(seconds=seconds)).isoformat().replace('+00:00', 'Z')
                value = capacity_after_retirement(Mock(return_value=self.blocked), self.retired, deadline)
                self.assertFalse(value['ready'])
                self.assertEqual(self.elapsed, seconds)


if __name__ == '__main__':
    unittest.main()
