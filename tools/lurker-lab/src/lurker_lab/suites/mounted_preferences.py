"""Exercise the fixed R02 preferences workload on an admitted native mount."""

import os

from .payload_files import PayloadDirectory, appledouble_records


PREFERENCES = "preferences"
SENTINEL = "unrelated"
TEMPORARY = "preferences.tmp"
SENTINEL_BYTES = b"unrelated record"
CONTENTS = {"first": b"first", "second": b"second"}


def check_records(directory, expected):
    entries = directory.names()
    content_names = {PREFERENCES, SENTINEL}
    sidecars = appledouble_records(directory, entries, content_names)
    content = entries - set(sidecars)
    if content != content_names:
        missing = sorted(content_names - content)
        unexpected = sorted(content - content_names)
        raise ValueError(f"preferences fixture must contain exactly two files. Missing {missing}. Unexpected {unexpected}.")
    preferences, published = directory.read(PREFERENCES)
    sentinel, unchanged = directory.read(SENTINEL)
    if preferences != expected or sentinel != SENTINEL_BYTES:
        raise ValueError("mounted preferences or unrelated bytes differ from the fixed workload")
    return {"entries": len(content), "appledouble": sorted(sidecars), "temporary_absent": True,
            "preferences_sha256": published["sha256"], "sentinel_sha256": unchanged["sha256"]}


def run_preferences_phase(guard, phase):
    """Publish both values and verify the second value on a final reopen."""
    if phase not in ("first", "second", "verify"):
        raise ValueError("unknown preferences phase")
    with PayloadDirectory(guard, create=phase == "first") as directory:
        if phase == "verify":
            return check_records(directory, CONTENTS["second"])
        if phase == "first":
            directory.create(SENTINEL, SENTINEL_BYTES)
        else:
            check_records(directory, CONTENTS["first"])
        expected = CONTENTS[phase]
        prepared = directory.create(TEMPORARY, expected)
        directory.check(writable=True)
        os.replace(TEMPORARY, PREFERENCES, src_dir_fd=directory.descriptor, dst_dir_fd=directory.descriptor)
        directory.sync()
        if phase == "first":
            directory.sync(root=True)
        verified = check_records(directory, expected)
        return verified | {"file_synced": prepared["file_synced"], "parent_synced": True}
