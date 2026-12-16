"""Allow-only native execution notifications for one admitted ELF inode."""

import inspect

from .linux_guard import root_path


def decode_exec_event(data):
    import struct
    if type(data) is not bytes or len(data) != 24:
        raise ValueError('execution event has an unsupported native length')
    length, version, reserved, metadata, mask, descriptor, pid = struct.unpack('=IBBHQii', data)
    if (length, version, reserved, metadata) != (24, 3, 0, 24):
        raise ValueError('execution event has unsupported native metadata')
    if mask == 0x4000 and descriptor == -1 and pid == 0:
        return {'kind': 'overflow', 'fd': None, 'pid': None}
    if mask != 0x40000 or descriptor < 0 or pid <= 1:
        raise ValueError('execution event is outside its fixed permission mask')
    return {'kind': 'execute', 'fd': descriptor, 'pid': pid}


class LinuxExecWatch:
    """The root owner must validate its lock and caller before construction.

    No application argument, request, input pipe, or credential is inspected.
    A callback can bind kernel process metadata before the allow response.
    Failure invalidates the observation; closing the group retires its marks.
    """
    def __init__(self, path, expected_sha256):
        import ctypes
        import os
        import platform
        import re
        if os.geteuid() != 0 or platform.system() != 'Linux':
            raise ValueError('execution watch requires its native Linux administrator')
        if not isinstance(expected_sha256, str) or re.fullmatch('[a-f0-9]{64}', expected_sha256) is None:
            raise ValueError('execution watch requires its admitted file digest')
        self.path = str(root_path(path))
        self.image = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        self.group = None
        self.marked = False
        self.failure = None
        self.events = self.allowed = 0
        try:
            self.original = self._file(os.fstat(self.image))
            self.sha256 = expected_sha256
            if (not 1 <= self.original['size'] <= 512 * 1024**2 or self.original['mode'] & 0o111 != 0o111
                    or os.pread(self.image, 4, 0) != b'\x7fELF' or self._hash() != self.sha256):
                raise ValueError('execution watch file is not the admitted ELF')
            self.libc = ctypes.CDLL(None, use_errno=True)
            self.libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
            self.libc.fanotify_init.restype = ctypes.c_int
            self.libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_ulonglong, ctypes.c_int, ctypes.c_char_p]
            self.libc.fanotify_mark.restype = ctypes.c_int
            descriptor = self.libc.fanotify_init(7, os.O_RDONLY | os.O_CLOEXEC | os.O_LARGEFILE)
            if descriptor < 0:
                raise OSError(ctypes.get_errno(), 'native execution notifications unavailable')
            self.group = descriptor
            self._check_file()
            # CLASS_CONTENT | NONBLOCK | CLOEXEC. Mark one canonical inode;
            # never mark a whole mount or request argument/access notifications.
            if self.libc.fanotify_mark(self.group, 5, 0x40000, -100, os.fsencode(self.path)) != 0:
                raise OSError(ctypes.get_errno(), 'native execution mark unavailable')
            self.marked = True
            self._check_file()
        except BaseException:
            if self.group is not None:
                os.close(self.group)
                self.group = None
            os.close(self.image)
            self.image = None
            raise

    @staticmethod
    def _file(info):
        return {name: getattr(info, 'st_' + name) for name in
                ('dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtime_ns', 'ctime_ns')}

    def _hash(self):
        import hashlib
        import os
        digest = hashlib.sha256()
        offset = 0
        while offset < self.original['size']:
            block = os.pread(self.image, min(1024**2, self.original['size'] - offset), offset)
            if not block:
                raise ValueError('execution watch file changed during digest observation')
            digest.update(block)
            offset += len(block)
        return digest.hexdigest()

    def _check_file(self):
        import os
        if (self._file(os.fstat(self.image)) != self.original
                or self._file(os.stat(root_path(self.path), follow_symlinks=False)) != self.original):
            raise ValueError('execution watch lost its original admitted inode')

    def poll(self, on_execute=None):
        import os
        import struct
        if self.group is None:
            raise ValueError('execution watch is already closed')
        processed = 0
        while processed < 64:
            try:
                data = os.read(self.group, 24)
            except BlockingIOError:
                break
            try:
                event = decode_exec_event(data)
            except ValueError:
                self.failure = self.failure or 'execution-event-invalid'
                raise
            if event['kind'] == 'overflow':
                self.failure = self.failure or 'execution-queue-overflow'
                processed += 1
                continue
            descriptor = event['fd']
            try:
                self.events += 1
                if self._file(os.fstat(descriptor)) != self.original:
                    raise ValueError('execution event refers to another inode')
                self._check_file()
                if on_execute is not None:
                    on_execute(event['pid'])
            except BaseException:
                self.failure = self.failure or 'execution-event-unproven'
                raise
            finally:
                try:
                    if os.write(self.group, struct.pack('=iI', descriptor, 1)) != 8:
                        raise ValueError('execution allow response is incomplete')
                    self.allowed += 1
                except BaseException:
                    self.failure = self.failure or 'execution-allow-unproven'
                    raise
                finally:
                    os.close(descriptor)
            processed += 1
        return processed

    def close(self, on_execute=None):
        import ctypes
        import os
        if self.group is None:
            raise ValueError('execution watch cannot repeat its original close')
        try:
            self._check_file()
            if self.marked:
                if self.libc.fanotify_mark(self.group, 6, 0x40000, -100, os.fsencode(self.path)) != 0:
                    raise OSError(ctypes.get_errno(), 'execution mark removal unproven')
                self.marked = False
            while self.poll(on_execute):
                pass
            self._check_file()
            if self._hash() != self.sha256 or self.failure is not None or self.events != self.allowed:
                raise ValueError('execution watch cannot prove a complete observation')
            return {'schema': 1, 'events': self.events, 'allowed': self.allowed,
                    'mark_removed': True, 'queue_empty': True, 'file_unchanged': True}
        finally:
            os.close(self.group)
            self.group = None
            os.close(self.image)
            self.image = None


def linux_exec_watch_source():
    return '\n'.join(inspect.getsource(value) for value in (root_path, decode_exec_event, LinuxExecWatch))
