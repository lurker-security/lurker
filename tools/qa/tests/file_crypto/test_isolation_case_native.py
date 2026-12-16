"""Assigned-VM fixed private sequence with an inert CLI, never the product."""

import os
import unittest

from file_crypto import test_isolation_root_native as preparation


@unittest.skipUnless(os.environ.get('LURKER_LAB_PUBLIC_INPUT'), 'pinned public PDF was not explicitly assigned')
class NativeIsolationCaseControls(preparation.NativeIsolationRootControls):
    exercise_startup = True
    file_io = True
    public_input = True
    file_case = True
