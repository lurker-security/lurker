"""Assigned VM namespace control with actual pinned payload preservation."""

import os
import platform
import unittest

from payload_control_support import native_payload_control


@unittest.skipUnless(platform.system() in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}
                     and os.environ.get('LURKER_LAB_ISOLATION_HOST') and os.environ.get('LURKER_LAB_STORAGE_INPUTS'),
                     'an assigned disposable VM and all four fixed public inputs are required; physical Mac excluded')
class NativeNamespaceControls(unittest.TestCase):
    def test_owned_native_mount_preserves_payload_through_namespace_operations(self):
        native_payload_control(self,'namespace-v1')
