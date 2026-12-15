"""Opt-in inert native startup with root, privilege, terminal and cleanup proof."""

from file_crypto import test_isolation_root_native as preparation


class NativeIsolationStartupControls(preparation.NativeIsolationRootControls):
    exercise_startup = True
