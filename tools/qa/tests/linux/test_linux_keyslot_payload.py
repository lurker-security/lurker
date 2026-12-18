from pathlib import Path
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.suites.linux.linux_keyslot_payload_control import PayloadVolume, STEPS, check


class LinuxKeyslotPayloadTests(unittest.TestCase):
    def volume(self):
        return PayloadVolume("/cli", "/sudo", "/losetup", Path("/fixture"), Path("/runtime"), "luks")

    def test_payload_is_reopened_with_both_keys_before_removal_and_the_survivor_after(self):
        volume = Mock()
        volume.key = Path("original.key")
        volume.survivor = Path("survivor.key")
        for name in ("initialize", "open_and_close", "keyslot", "removed_key_refused"):
            getattr(volume, name).return_value = True
        self.assertEqual(list(check(volume)), [True] * len(STEPS))
        self.assertEqual(volume.mock_calls, [
            call.initialize(),
            call.open_and_close(volume.key, write=True),
            call.keyslot("addKey", "--new-key-slot", 1, "--key-file", volume.key, "--new-key-file", volume.survivor),
            call.open_and_close(volume.key),
            call.open_and_close(volume.survivor),
            call.keyslot("removeKey", "--key-slot", 0, "--key-file", volume.survivor),
            call.removed_key_refused(),
            call.open_and_close(volume.survivor),
        ])

    def test_removed_key_must_return_an_error_and_leave_no_open_resources(self):
        for exit_status, closed, expected in ((2, True, True), (0, True, False), (-15, True, False), (2, False, False)):
            with self.subTest(exit_status=exit_status, closed=closed):
                volume = self.volume()
                with patch.object(volume, "original_closed", side_effect=[True, closed]), \
                        patch.object(volume, "storage_command", return_value=exit_status) as command:
                    self.assertEqual(volume.removed_key_refused(), expected)
                command.assert_called_once_with("mount", "--key-file", volume.key, volume.source, volume.mounts["privileged"])

    def test_cleanup_retains_a_timed_out_original_process_without_dispatching_commands(self):
        volume = self.volume()
        volume.retained = True
        with patch("lurker_lab.suites.linux.linux_keyslot_payload_control.mount_at") as lookup:
            self.assertFalse(volume.cleanup_owned())
        lookup.assert_not_called()
