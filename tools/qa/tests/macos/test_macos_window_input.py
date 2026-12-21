from contextlib import nullcontext
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.suites.macos.macos_window_input import AppKitMouse, CGPoint, MacWindowInput


class MacWindowInputTests(unittest.TestCase):
    def setUp(self):
        self.server = Mock()
        self.server.owned.side_effect = nullcontext
        self.enterContext(patch('lurker_lab.suites.macos.macos_window_input.AppKitMouse'))
        self.child = Mock(pid=123)
        self.child.poll.return_value = None
        self.window = {'pid': 123, 'window': 321, 'width': 800, 'height': 600}
        self.geometry = self.window | {'x': -100, 'y': 300}
        self.server.focused.return_value = True
        self.server.visible.return_value = self.geometry
        self.server.executable.return_value = '/app/lurker-desktop'
        with patch('lurker_lab.suites.macos.macos_window_input.ct.CDLL'), patch('lurker_lab.suites.macos.macos_window_input.MacInputDelivery'):
            self.controls = MacWindowInput(self.server, self.child, '/app/lurker-desktop', self.window)
        self.controls.approved.return_value = True

    def test_click_posts_only_to_the_expected_process_at_the_relative_point(self):
        self.controls.mouse.side_effect = [10, 11]
        self.controls.click(300, 400)
        self.assertEqual(self.controls.integer.call_args_list, [
            call(10, 1, 1), call(10, 91, 321), call(10, 92, 321),
            call(11, 1, 1), call(11, 91, 321), call(11, 92, 321)])
        self.assertEqual(self.controls.post.call_args_list, [call(123, 10), call(123, 11)])
        self.assertEqual([(kind, number, point.x, point.y)
                          for (kind, number, point), _ in self.controls.mouse.call_args_list],
                         [(1, 321, 300, 400), (2, 321, 300, 400)])

    def test_missing_quartz_event_is_not_copied_or_posted(self):
        factory = Mock()
        factory.get.side_effect = [17, None]
        factory.bounds.return_value.size.height = 1440
        self.assertIsNone(AppKitMouse.__call__(factory, 1, 321, CGPoint(190, 68)))
        point = factory.make.call_args.args[3]
        self.assertEqual((point.x, point.y), (190, 1372))
        factory.retain.assert_not_called()
        factory.finish.assert_called_once_with(17, factory.drain)
        self.controls.mouse.return_value = None
        with self.assertRaises(ValueError):
            self.controls.click(10, 5)
        self.controls.post.assert_not_called()

    def test_window_movement_before_delivery_withholds_the_click(self):
        self.server.visible.side_effect = [self.geometry, self.geometry | {'y': 299}]
        with self.assertRaisesRegex(ValueError, 'original target'):
            self.controls.click(70, 30)
        self.controls.post.assert_not_called()

    def test_window_replacement_after_event_creation_prevents_dispatch(self):
        self.server.visible.side_effect = [self.geometry, self.geometry | {'window': 502}]
        with self.assertRaisesRegex(ValueError, 'original window'):
            self.controls.click(0, 0)
        self.controls.post.assert_not_called()

    def test_focus_loss_between_character_events_withholds_remaining_input(self):
        self.controls.key.side_effect = [10, 11, 12, 13]
        self.server.focused.side_effect = [True, True, False]
        with self.assertRaisesRegex(ValueError, 'original window'):
            self.controls.text('ab')
        self.assertEqual(self.controls.post.call_args_list, [call(123, 10), call(123, 11)])

    def test_missing_approval_or_invalid_bounds_prevents_dispatch(self):
        self.controls.approved.return_value = False
        with self.assertRaises(PermissionError):
            self.controls.click(0, 0)
        self.controls.approved.return_value = True
        with self.assertRaisesRegex(ValueError, 'outside'):
            self.controls.click(self.window['width'], 0)
        self.server.executable.return_value = '/other/lurker-desktop'
        with self.assertRaisesRegex(ValueError, 'original window'):
            self.controls.click(0, 0)
        self.controls.mouse.assert_not_called()
        self.controls.post.assert_not_called()

    def test_select_all_uses_command_a_only_on_the_original_child(self):
        self.controls.key.side_effect = [9, 10, 11, 12]
        self.controls.select_all()
        self.assertEqual(self.controls.key.call_args_list, [call(None, 55, True), call(None, 0, True),
                                                           call(None, 0, False), call(None, 55, False)])
        self.assertEqual(self.controls.flags.call_args_list, [call(9, 1 << 20), call(10, 1 << 20),
                                                             call(11, 1 << 20), call(12, 0)])
        self.assertEqual(self.controls.post.call_args_list, [call(123, i) for i in range(9, 13)])
        self.controls.delivery.tag.assert_called_once_with((9, 10, 11, 12))
        self.controls.delivery.confirm.assert_called_once()

    def test_delivery_failure_stops_before_the_next_character(self):
        self.controls.key.side_effect = [10, 11]
        self.controls.delivery.confirm.side_effect = ValueError('no delivery')
        with self.assertRaisesRegex(ValueError, 'no delivery'):
            self.controls.text('ab')
        self.assertEqual(self.controls.post.call_count, 2)

    def test_ascii_paths_and_sizes_use_distinct_key_positions(self):
        self.controls.key.side_effect = list(range(10, 20))
        self.controls.text('/5Mi_')
        self.assertEqual(self.controls.key.call_args_list,
                         [call(None, code, state) for code in (44, 23, 46, 34, 27) for state in (True, False)])
        self.assertEqual([c.args[1] for c in self.controls.flags.call_args_list[::2]],
                         [0, 0, 1 << 17, 0, 1 << 17])

    def test_unicode_input_uses_private_event_data(self):
        self.controls.key.side_effect = [10, 11]
        self.controls.text('😀')
        handle, size, units = self.controls.unicode.call_args.args
        self.assertEqual((handle, size, list(units)), (10, 2, [0xd83d, 0xde00]))
        self.assertEqual(self.controls.post.call_args_list, [call(123, 10), call(123, 11)])
