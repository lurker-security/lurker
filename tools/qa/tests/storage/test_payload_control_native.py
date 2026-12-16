"""Assigned VM-only mounted I/O control; no product qualification credit."""

import os
import platform
import unittest

from payload_control_support import native_payload_control


@unittest.skipUnless(platform.system() in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}
                     and os.environ.get('LURKER_LAB_ISOLATION_HOST') and os.environ.get('LURKER_LAB_STORAGE_INPUTS'),
                     'an assigned disposable VM and all four fixed public inputs are required; physical Mac excluded')
class NativePayloadControls(unittest.TestCase):
    def test_owned_native_memory_mount_runs_all_three_real_payload_phases_and_retires(self):
        native_payload_control(self,'payload-v1')
