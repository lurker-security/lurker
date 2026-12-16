"""Assigned-VM pinned PDF access after the permanent unprivileged transition."""

import os
import unittest

from file_crypto import test_isolation_root_native as preparation


@unittest.skipUnless(os.environ.get('LURKER_LAB_PUBLIC_INPUT'), 'pinned public PDF was not explicitly assigned')
class NativeIsolationInputControls(preparation.NativeIsolationRootControls):
    exercise_startup = True
    file_io = True
    public_input = True
