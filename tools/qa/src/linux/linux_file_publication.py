"""Observe publication of one regular-file replacement through Linux inotify."""

import ctypes
import os
import re
import struct


MODIFY = 0x0002
ATTRIB = 0x0004
CLOSE_WRITE = 0x0008
MOVED_FROM = 0x0040
MOVED_TO = 0x0080
CREATE = 0x0100
DELETE = 0x0200
DELETE_SELF = 0x0400
MOVE_SELF = 0x0800
OVERFLOW = 0x4000
IGNORED = 0x8000
ISDIR = 0x40000000
WATCH_MASK = MODIFY | ATTRIB | CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE | DELETE_SELF | MOVE_SELF
INOTIFY_EVENT = struct.Struct('=iIII')


def publish_events(data, watch, name, *, observations=None):
    """Observe one rename into the parent of a private staging directory."""
    if len(data) > 32768:
        raise ValueError('replacement publication event data is outside its bound')
    events = []
    cursor = 0
    while cursor < len(data):
        if len(data) - cursor < INOTIFY_EVENT.size:
            raise ValueError('replacement publication has a truncated event')
        descriptor, mask, cookie, length = INOTIFY_EVENT.unpack_from(data, cursor)
        cursor += INOTIFY_EVENT.size
        if (descriptor != watch or length == 0 or length > 256 or length % 4 or cursor + length > len(data)
                or mask & (OVERFLOW | IGNORED | DELETE_SELF | MOVE_SELF)):
            raise ValueError('replacement publication watch is incomplete')
        leaf, separator, padding = data[cursor:cursor + length].partition(b'\0')
        if not separator or not leaf or b'/' in leaf or any(padding):
            raise ValueError('replacement publication has an invalid event name')
        if observations is not None and len(observations) < 64:
            role = 'destination' if leaf == name else 'stage' if leaf.startswith(b'.lurker-vault-') else 'other'
            observations.append(dict(role=role, mask=mask, cookie=cookie != 0))
        events.append((leaf, mask, cookie))
        cursor += length
    # The CLI renames container from a child directory. This watch can see
    # only MOVED_TO. Require the directory to appear and disappear in order.
    if len(events) < 3:
        return False
    # The creator can close the writer after it renames the pinned file.
    # There must be no write or second rename at the destination.
    changes = [event for event in events if event[0] == name]
    if (not changes or changes[0][1] != MOVED_TO or changes[0][2] == 0
            or changes[1:] not in ([], [(name, CLOSE_WRITE, 0)])):
        return False
    events = [event for event in events if event != (name, CLOSE_WRITE, 0)]
    stage = events[0][0]
    if (not re.fullmatch(rb'\.lurker-vault-[A-Za-z0-9]{6}', stage)
            or events[0] != (stage, CREATE | ISDIR, 0) or events[-1] != (stage, DELETE | ISDIR, 0)):
        return False
    return [event for event in events[1:-1] if event != (stage, ATTRIB | ISDIR, 0)] == changes[:1]


class ReplacementWatch:
    def __init__(self, parent):
        libc = ctypes.CDLL(None, use_errno=True)
        descriptor = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if descriptor < 0:
            raise OSError(ctypes.get_errno(), 'cannot create the Linux replacement publication watch')
        self.observations = []
        self.descriptor = descriptor
        self.watch = libc.inotify_add_watch(descriptor, os.fsencode(f'/proc/self/fd/{parent}'), WATCH_MASK)
        if self.watch < 0:
            error = ctypes.get_errno()
            self.close()
            raise OSError(error, 'cannot watch the original private source directory')

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.close()

    def close(self):
        os.close(self.descriptor)

    def published(self, name):
        try:
            first = os.read(self.descriptor, 32768)
        except BlockingIOError:
            return False
        try:
            os.read(self.descriptor, 32768)
        except BlockingIOError:
            return publish_events(first, self.watch, os.fsencode(name), observations=self.observations)
        raise ValueError('replacement publication event data exceeded its bound')
