"""Read the native DragonFly mount FSID under the original fixture lock."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from .bundles import load_json
from .mount_paths import mount_root_metadata, open_mount_directory
from .pkg_guard import boot_fields, boot_matches, guard_owner, root_path


DRAGONFLY_FIXTURE_BASE = '/var/db/lurker-lab/dfly-storage'


def observe_dragonfly_mount(request):
    import ctypes
    import os
    import platform
    import re

    if (os.geteuid() != 0 or platform.system() != 'DragonFly' or platform.machine() != 'x86_64'
            or ctypes.sizeof(ctypes.c_long) != 8 or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'transaction', 'path'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['path'] != f'{DRAGONFLY_FIXTURE_BASE}/{request["transaction"]}/mnt'):
        raise ValueError('DragonFly mount observation requires its assigned native fixture')
    guard_owner(request['lock'])

    class Statfs(ctypes.Structure):
        # DragonFly sys/mount.h uses 64-bit counters and 16/80-byte names.
        _fields_ = [('counters', ctypes.c_long * 8), ('fsid', ctypes.c_int32 * 2),
                    ('owner', ctypes.c_uint32), ('type', ctypes.c_int), ('flags', ctypes.c_int),
                    ('writes', ctypes.c_long * 2), ('filesystem', ctypes.c_char * 16),
                    ('mountpoint', ctypes.c_char * 80), ('reads', ctypes.c_long * 2),
                    ('spare1', ctypes.c_short), ('source', ctypes.c_char * 80),
                    ('spare2', ctypes.c_short), ('spare', ctypes.c_long * 2)]

    if ctypes.sizeof(Statfs) != 320 or Statfs.fsid.offset != 64 or Statfs.source.offset != 218:
        raise ValueError('DragonFly native statfs has an unknown ABI')
    native = ctypes.CDLL(None, use_errno=True).fstatfs
    native.argtypes, native.restype = [ctypes.c_int, ctypes.c_void_p], ctypes.c_int
    path = request['path']
    descriptor = open_mount_directory(path)
    try:
        before = mount_root_metadata(os.fstat(descriptor))
        output = ctypes.create_string_buffer(65536)
        if native(descriptor, output) != 0:
            raise ValueError('DragonFly administrator descriptor statfs is unavailable')
        value = Statfs.from_buffer(output)
        names = {name: bytes(getattr(value, name)).decode('utf-8', 'strict') for name in ('mountpoint', 'source', 'filesystem')}
        fsid = bytes(value.fsid).hex()
        if (not int(fsid, 16) or names['mountpoint'] != path or names['filesystem'] != 'ufs'
                or re.fullmatch(r'/dev/mapper/lurker_luks1_[0-9]+_[0-9]+_[0-9]+', names['source']) is None
                or before['uid'] != request['lock']['uid'] or value.flags & 1):
            raise ValueError('DragonFly administrator statfs does not identify the original writable UFS mount')
        current = open_mount_directory(path)
        try:
            if mount_root_metadata(os.fstat(current)) != before or mount_root_metadata(os.fstat(descriptor)) != before:
                raise ValueError('DragonFly mounted directory changed during administrator observation')
        finally:
            os.close(current)
        guard_owner(request['lock'])
        return {'schema': 1, 'system': 'DragonFly', 'fsid': fsid, 'readonly': False, 'root': before, **names}
    finally:
        os.close(descriptor)


def administrator_dragonfly_mount_source():
    functions = (unique_object, reject_constant, load_json, root_path, boot_fields, boot_matches, guard_owner,
                 open_mount_directory, mount_root_metadata, observe_dragonfly_mount)
    source = '\n'.join(inspect.getsource(function) for function in functions)
    return f'import json,sys\nDRAGONFLY_FIXTURE_BASE={DRAGONFLY_FIXTURE_BASE!r}\n' + source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly mount observation request exceeds its bound')
 print(json.dumps(observe_dragonfly_mount(load_json(raw)),sort_keys=True,allow_nan=False))
except Exception as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__},sort_keys=True))
 raise SystemExit(1)
'''
