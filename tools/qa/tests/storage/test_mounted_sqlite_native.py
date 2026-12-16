"""Actual assigned-VM native mount and SQLite control; no Lurker acceptance credit."""

import os
import platform
import unittest

from payload_control_support import native_payload_control


@unittest.skipUnless(platform.system() in {'Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'}
                     and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'requires an assigned disposable VM; physical Mac is excluded')
class NativeMountedSQLiteControls(unittest.TestCase):
    def test_native_memory_filesystem_runs_wal_phases_and_retires_after_original_worker(self):
        native_payload_control(self, 'sqlite-v1')
