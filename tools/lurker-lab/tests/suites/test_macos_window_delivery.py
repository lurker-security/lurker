from contextlib import nullcontext
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos.macos_window_delivery import EVENTS, MacInputDelivery, USER_DATA


class MacInputDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.owner = Mock()
        self.owner.target.return_value = {'pid': 52}
        self.owner.server.owned.side_effect = nullcontext
        self.delivery = MacInputDelivery.__new__(MacInputDelivery)
        for name in ('tap', 'source', 'loop', 'add', 'remove', 'invalidate', 'get_tag', 'set_tag', 'enabled', 'run'):
            setattr(self.delivery, name, Mock())
        self.delivery.port, self.delivery.invalid, self.delivery.awaiting = None, False, []
        self.delivery.mode = 4

    def test_scoped_passive_tap_accepts_each_tag_once_and_is_released(self):
        d = self.delivery
        with d.watch(self.owner):
            self.assertEqual(d.tap.call_args.args[:4], (52, 1, 1, sum(1 << k for k in EVENTS)))
            d.tag([8, 9])
            d.get_tag.side_effect = list(d.awaiting)
            d.observe(None, 10, 8, None)
            d.observe(None, 11, 9, None)
        self.assertEqual(d.get_tag.call_args.args, (9, USER_DATA))
        self.assertEqual(d.counts, {'keyboard': 2, 'mouse_down': 0, 'mouse_up': 0})
        d.remove.assert_called_once()
        d.invalidate.assert_called_once()

    def test_missing_tap_is_a_refusal(self):
        self.delivery.tap.return_value = None
        with self.assertRaises(PermissionError), self.delivery.watch(self.owner):
            self.fail('missing input observation')

    def test_dropped_event_fails_at_original_deadline(self):
        d = self.delivery
        with self.assertRaises(ValueError), d.watch(self.owner):
            d.tag([8, 9])
            with patch('lurker_lab.suites.macos.macos_window_delivery.time.monotonic', side_effect=[0, 3]):
                d.confirm()
        d.invalidate.assert_called_once()

    def test_foreign_or_out_of_order_input_invalidates_observation(self):
        d = self.delivery
        with self.assertRaises(ValueError), d.watch(self.owner):
            d.tag([8, 9])
            d.get_tag.return_value = 0
            d.observe(None, 10, 999, None)

    def test_queued_foreign_input_stops_before_next_post_and_released_port_is_never_used(self):
        d = self.delivery
        with self.assertRaisesRegex(ValueError, 'original process'), d.watch(self.owner):
            d.run.side_effect = lambda *args: d.observe(None, 10, 55, None)
            d.tag([8, 9])
        d.set_tag.assert_not_called()
        self.assertIsNone(d.port)
        with self.assertRaisesRegex(ValueError, 'not active'):
            d.confirm()
