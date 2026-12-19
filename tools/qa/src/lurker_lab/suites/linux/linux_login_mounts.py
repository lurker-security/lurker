"""Disposable Linux FUSE views on hosts with a confined mount helper."""

from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import stat

from lurker_lab.common.mount_paths import open_mount_directory
from .linux_create_policy import no_private_sessions
from .linux_cross_mode_control import mount_at


class LoginMounts:
    """Keep FUSE mounts inside one owned login runtime on confined hosts."""

    def __init__(self, parent, case):
        from lurker_lab.common.build_temporary import prepare_temporary
        self.parent = parent
        self.original = self.inspect(parent)
        self.claim = prepare_temporary(temp_root=parent)
        self.base = Path(self.claim['path'])
        case.add_evidence('login-mount-parent', self.claim)
        self.tmp = self.base / 'tmp'
        self.payload = self.base / 'payload'
        self.target = self.payload / 'mount'
        self.runtime = self.tmp / ('lurker-userspace-' + str(os.getuid()))

    @staticmethod
    def inspect(path):
        fd = open_mount_directory(str(path))
        try:
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or st.st_mode != 0o40700:
                raise ValueError('A private login mount directory is required')
            return st.st_dev, st.st_ino
        finally:
            os.close(fd)

    def check(self):
        if (self.inspect(self.parent) != self.original or self.base.parent != self.parent
                or self.inspect(self.base) != (self.claim['device'], self.claim['inode'])
                or self.claim['device'] != self.original[0]):
            raise ValueError('Login mount parent identity changed')

    def initialize(self):
        self.check()
        self.directories = {}
        for path in (self.tmp, self.payload, self.target):
            path.mkdir(mode=0o700)
            self.directories[path] = self.inspect(path)

    def retire(self, operation_fd):
        # Both the ordinary source and operation locks are held by the caller.
        # The unrelated-user traversal check needs an otherwise empty parent.
        self.check()
        if (any(mount_at(p) is not None for p in (self.base, self.payload, self.target, self.tmp, self.runtime))
                or len(self.directories) != 3
                or any(self.inspect(path) != identity for path, identity in self.directories.items())
                or not no_private_sessions(self.tmp)
                or set(self.base.iterdir()) != {self.tmp, self.payload}
                or list(self.payload.iterdir()) != [self.target] or list(self.target.iterdir())):
            raise ValueError('Unreleased or changed login mount fixture')
        lock = self.runtime / 'operation.lock'
        if os.path.lexists(lock):
            if operation_fd is None or not os.path.samestat(os.fstat(operation_fd), lock.lstat()):
                raise ValueError('Changed login mount lock')
            lock.unlink()
        if os.path.lexists(self.runtime):
            self.runtime.rmdir()
        # No recursive deletion of user-runtime trees.
        for path in (self.target, self.payload, self.tmp):
            if self.inspect(path) != self.directories[path]:
                raise ValueError('Changed login mount directory')
            path.rmdir()
        self.check()
        self.base.rmdir()
        if os.path.lexists(self.base):
            raise ValueError('Unresolved login mount fixture')

    def release(self, source):
        """Guard both the source inode and the transport lock through teardown."""
        with ExitStack() as held:
            operation = None
            for path in (self.runtime / 'operation.lock', source):
                if not os.path.lexists(path):
                    continue
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                held.callback(os.close, fd)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                    raise ValueError('Unexpected runtime or source inode')
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if not os.path.samestat(info, path.lstat()):
                    raise ValueError('Changed runtime or source inode')
                if path != source:
                    operation = fd
            self.retire(operation)
