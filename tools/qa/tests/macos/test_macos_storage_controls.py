from pathlib import Path
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.suites.macos import macos_storage_controls as ui


class MacStorageControlsTest(unittest.TestCase):
    def setUp(self):
        self.owner = Mock(window={'width': 1340, 'height': 888})
        self.digest = self.enterContext(patch.object(ui, 'sha256_file', return_value='desktop'))
        self.controls = ui.MacStorageControls(self.owner, 'desktop')

    def test_create_order_and_submit_are_separate(self):
        self.controls.create(Path('/owned/image.dmg'), 'pass', 'confirm')
        self.assertEqual(self.owner.text.call_args_list,
                         [call('/owned/'), call('image.dmg'), call('0.5'), call('pass'), call('confirm')])
        self.assertEqual(self.owner.shortcut.call_args_list, [call('tab')] * 5)
        self.assertEqual(self.owner.select_all.call_count, 5)
        self.controls.submit('create')
        self.owner.shortcut.assert_called_with('tab')
        self.owner.click.assert_called_once_with(1090, 816)

    def test_refusal_uses_the_same_create_button_then_keyboard_validation(self):
        self.controls.submit('mismatch')
        self.assertEqual(self.owner.shortcut.call_args_list, [call('tab'), call('submit')])
        self.owner.click.assert_called_once_with(1090, 816)

    def test_manage_targets_and_selection_persist(self):
        self.controls.manage()
        self.controls.unlock('/owned/image.dmg', 'pass', '/owned/mnt')
        self.controls.close_row()
        self.controls.close_row()
        self.assertEqual(self.owner.shortcut.call_args_list, [call('manage'), call('tab'), call('tab')])
        self.assertEqual(self.owner.click.call_args_list, [
            call(600, 558), call(600, 520), call(600, 208), call(1070, 273), call(1070, 273)])

    def test_changed_binary_or_lost_focus_withholds_text(self):
        self.digest.return_value = 'changed'
        with self.assertRaisesRegex(ValueError, 'executable'):
            self.controls.replace('private')
        self.digest.return_value = 'desktop'
        self.owner.target.side_effect = ValueError('focus')
        with self.assertRaisesRegex(ValueError, 'focus'):
            self.controls.replace('private')
        self.owner.text.assert_not_called()

    def test_ambiguous_window_size_refuses_controls(self):
        self.owner.window['width'] = 1280
        with self.assertRaisesRegex(ValueError, 'geometry'):
            ui.MacStorageControls(self.owner, 'desktop')
