"""Bounded native Assuan identity query and same-connection agent shutdown."""

import ctypes
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import time


def socket_identity(path):
    info = Path(path).lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('agent socket is not private and login-owned')
    return {'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid, 'mode': stat.S_IMODE(info.st_mode)}


def peer_identity(connection):
    if sys.platform.startswith('linux'):
        pid, uid, gid = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
        return {'pid': pid, 'uid': uid, 'gid': gid}
    library = ctypes.CDLL(None, use_errno=True)
    function = library.getpeereid
    function.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
    function.restype = ctypes.c_int
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if function(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)):
        raise OSError(ctypes.get_errno(), 'native agent peer credentials unavailable')
    return {'pid': None, 'uid': uid.value, 'gid': gid.value}


class AgentConnection:
    """Only GETINFO pid and an explicitly authorized KILLAGENT are available."""
    def __init__(self, path, expected_socket, expected_pid=None, timeout=5, *, peer_pid=None):
        self.path, self.expected_pid = Path(path), expected_pid
        if (not self.path.is_absolute() or len(os.fsencode(self.path)) > 100 or not 0 < timeout <= 10
                or (expected_pid is not None and (type(expected_pid) is not int or not 0 < expected_pid < 2**31))):
            raise ValueError('invalid bounded agent connection input')
        self.expected_socket = dict(expected_socket)
        if peer_pid is not None and (type(peer_pid) is not int or not 0 < peer_pid < 2**31):
            raise ValueError('invalid native socket creator PID')
        self.expected_peer_pid = expected_pid if peer_pid is None else peer_pid
        self.deadline, self.buffer = time.monotonic() + timeout, bytearray()
        self.verified, self.kill_sent = False, False
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._socket_unchanged()
            self._remaining()
            self.socket.connect(str(self.path))
            self._socket_unchanged()
            self.peer = peer_identity(self.socket)
            if self.peer['uid'] != os.getuid() or (self.expected_peer_pid is not None and self.peer['pid'] not in (None, self.expected_peer_pid)):
                raise ValueError('agent peer does not match the owned process')
            if self._reply():
                raise ValueError('unexpected data in agent greeting')
        except BaseException:
            self.socket.close()
            raise

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('agent protocol observation deadline')
        self.socket.settimeout(remaining)

    def _socket_unchanged(self):
        if socket_identity(self.path) != self.expected_socket:
            raise ValueError('agent socket identity changed')

    def _line(self):
        while b'\n' not in self.buffer:
            self._remaining()
            chunk = self.socket.recv(1024)
            if not chunk or len(self.buffer) + len(chunk) > 4096:
                raise ValueError('incomplete or oversized agent reply')
            self.buffer.extend(chunk)
        line, _, remainder = self.buffer.partition(b'\n')
        self.buffer = bytearray(remainder)
        return bytes(line)

    def _reply(self):
        data = []
        for _ in range(16):
            line = self._line()
            if line == b'OK' or line.startswith(b'OK '):
                return data
            if line.startswith(b'#'):
                continue
            if line.startswith(b'D ') and len(data) < 2:
                data.append(line[2:])
                continue
            # Never persist unexpected server strings, key material or error text.
            raise ValueError('unexpected agent reply class')
        raise ValueError('agent reply exceeds its record bound')

    def verify(self):
        if self.verified or self.kill_sent:
            raise ValueError('agent identity query is not repeatable')
        self._socket_unchanged()
        self._remaining()
        self.socket.sendall(b'GETINFO pid\n')
        values = self._reply()
        if (len(values) != 1 or re.fullmatch(rb'[1-9][0-9]{0,9}', values[0]) is None
                or (self.expected_pid is not None and int(values[0]) != self.expected_pid)
                or (self.expected_peer_pid is None and self.peer['pid'] is not None and int(values[0]) != self.peer['pid'])):
            raise ValueError('agent protocol PID differs from the owned child')
        self._socket_unchanged()
        self.verified = True
        return int(values[0])

    def shutdown(self):
        if self.expected_pid is None or not self.verified or self.kill_sent:
            raise ValueError('agent shutdown lacks a fresh identity query')
        self._socket_unchanged()
        self._remaining()
        self.kill_sent = True
        self.socket.sendall(b'KILLAGENT\n')
        if self._reply():
            raise ValueError('unexpected agent shutdown data')
        return True

    def close(self):
        self.socket.close()
