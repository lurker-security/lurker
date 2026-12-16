"""Assigned VM control for real unrelated-account access denial and parent traversal."""

import os
import platform
import unittest

from payload_control_support import native_payload_control


@unittest.skipUnless(platform.system() in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}
                     and os.environ.get('LURKER_LAB_ISOLATION_HOST') and os.environ.get('LURKER_LAB_STORAGE_INPUTS'),
                     'an assigned disposable VM and all four fixed public inputs are required; physical Mac excluded')
class NativeMountPrivacyControls(unittest.TestCase):
    def test_original_unrelated_uid_cannot_read_the_owned_mount_or_fixed_payload(self):
        native_payload_control(self,'privacy-v1')
