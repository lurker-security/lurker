"""Apply the sticky bit to a private, test-user temporary root for one case."""

from contextlib import contextmanager
import os
from pathlib import Path
import stat
import sys


@contextmanager
def private_temporary(case, identity, *, resume=False):
    root = {'darwin': '/private/tmp/lurker', 'freebsd': '/tmp/lurker'}.get(sys.platform)
    if root is None or identity.uid != os.geteuid() or identity.uid == 0:
        yield
        return
    with sticky_directory(Path(root), identity.uid) as changed:
        yield
    if changed:
        label = 'reboot-temporary-root' if resume else 'temporary-root'
        case.add_evidence(label, dict(before='0700', during='1700', restored=True))


@contextmanager
def sticky_directory(root, uid):
    # BSD can clear the sticky bit when it creates a directory with mode 1700.
    try:
        initial = root.lstat()
    except FileNotFoundError:
        initial = None
    if initial is None or initial.st_uid != uid or initial.st_mode != (stat.S_IFDIR | 0o700):
        yield False
        return

    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def check(mode):
        current = os.fstat(descriptor)
        if (not os.path.samestat(initial, current) or current.st_uid != uid
                or stat.S_IMODE(current.st_mode) != mode):
            raise ValueError("The private temporary directory changed.")

    try:
        check(0o700)
        os.fchmod(descriptor, 0o1700)
        try:
            check(0o1700)
            yield True
        finally:
            # Restore only the pinned directory. Do not follow a replacement.
            check(0o1700)
            os.fchmod(descriptor, 0o700)
            check(0o700)
            if not os.path.samestat(initial, root.lstat()):
                raise ValueError("The temporary directory path changed.")
    finally:
        os.close(descriptor)
