import struct
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_exec_watch import LinuxExecWatch, decode_exec_event


class LinuxExecutionEventTests(unittest.TestCase):
    def event(self, *, length=24, version=3, reserved=0, metadata=24, mask=0x40000, descriptor=19, pid=123):
        return struct.pack('=IBBHQii', length, version, reserved, metadata, mask, descriptor, pid)

    def test_native_permission_event_preserves_only_kernel_descriptor_and_process(self):
        self.assertEqual(decode_exec_event(self.event()), {'kind': 'execute', 'fd': 19, 'pid': 123})

    def test_overflow_is_a_distinct_failure_signal_and_never_an_absence_observation(self):
        self.assertEqual(decode_exec_event(self.event(mask=0x4000, descriptor=-1, pid=0)),
                         {'kind': 'overflow', 'fd': None, 'pid': None})

    def test_unknown_native_layouts_and_masks_are_not_accepted(self):
        values = [self.event()[:-1], self.event() + b'x']
        values.extend(self.event(**change) for change in ({'length': 28}, {'version': 2}, {'reserved': 1},
                      {'metadata': 28}, {'mask': 0x20}, {'descriptor': -1}, {'pid': 0}, {'pid': 1},
                      {'mask': 0x4000, 'descriptor': -1, 'pid': 123}))
        for value in values:
            with self.subTest(size=len(value)), self.assertRaises(ValueError):
                decode_exec_event(value)

    def test_login_user_cannot_create_a_permission_watch(self):
        with patch('os.geteuid', return_value=1000), self.assertRaisesRegex(ValueError, 'administrator'):
            LinuxExecWatch('/usr/bin/true', '0' * 64)
