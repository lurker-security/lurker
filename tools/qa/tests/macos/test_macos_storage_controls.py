from pathlib import Path
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.suites.macos import macos_storage_controls as ui


class MacStorageControlsTest(unittest.TestCase):
    def setUp(self):
        self.owner = Mock(window={'width': 1160, 'height': 848})
        self.digest = self.enterContext(patch.object(ui, 'sha256_file', return_value='desktop'))
        self.controls = ui.MacStorageControls(self.owner, 'desktop')

    def test_create_order_and_submit_are_separate(self):
        self.controls.create(Path('/owned/image.dmg'), 'pass', 'confirm')
        self.assertEqual(self.owner.text.call_args_list,
                         [call('/owned/image.dmg'), call('512MiB'), call('pass'), call('confirm')])
        self.assertEqual(self.owner.select_all.call_count, 4)
        self.controls.submit('create')
        self.assertEqual(self.owner.click.call_args_list, [
            call(600, 325), call(600, 383), call(600, 440), call(600, 498), call(1004, 808)])

    def test_refusal_uses_the_same_create_button_once(self):
        self.controls.submit('mismatch')
        self.owner.shortcut.assert_not_called()
        self.owner.click.assert_called_once_with(1004, 808)

    def test_mount_and_unmount_target_the_same_mountpoint(self):
        self.controls.unlock('/owned/image.dmg', 'pass', '/owned/mnt')
        self.controls.submit('unlock')
        self.controls.dismiss()
        self.controls.close_row('/owned/mnt')
        self.owner.shortcut.assert_called_once_with('escape')
        self.assertEqual(self.owner.text.call_args_list, [
            call('/owned/image.dmg'), call('/owned/mnt'), call('pass'), call('/owned/mnt')])
        self.assertEqual(self.owner.click.call_args_list, [
            call(75, 274), call(600, 381), call(600, 439), call(600, 496), call(1004, 808),
            call(75, 311), call(600, 325), call(1004, 808)])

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
