"""Assigned-VM terminal, null and entropy access in the protected native root."""

from file_crypto import test_isolation_root_native as preparation


class NativeIsolationFileIOControls(preparation.NativeIsolationRootControls):
    exercise_startup = True
    file_io = True
