"""Read a positive OpenBSD FSID with protected OS Python and the original lock."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from .bsd_reboot_handoff import confirmed_bsd_handoff
from .bundles import load_json
from .mount_paths import mount_root_metadata, open_mount_directory
from .openbsd_guard import boot_identity, guard_owner, root_path


def observe_openbsd_mount(request, *, allow_confirmed_reboot=False):
    import ctypes
    import os
    import platform
    if (os.geteuid() != 0 or platform.system() != 'OpenBSD' or platform.machine() not in {'amd64','arm64'}
            or ctypes.sizeof(ctypes.c_long) != 8 or not isinstance(request, dict)
            or set(request) != {'schema','lock','path'} or type(request['schema']) is not int or request['schema'] != 1):
        raise ValueError('native OpenBSD mount observation requires its administrator request')
    guard_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    guard_owner(request['lock'], **guard_options)

    class StatfsPrefix(ctypes.Structure):
        # OpenBSD sys/mount.h: flags/block dimensions, ten 64-bit counters,
        # FSID, name limit, owner, mount time, and the four bounded names.
        # The kernel writes into a larger buffer, including mount_info.
        _fields_ = [('flags',ctypes.c_uint32), ('bsize',ctypes.c_uint32), ('iosize',ctypes.c_uint32),
                    ('counters',ctypes.c_uint64*10), ('fsid',ctypes.c_int32*2),
                    ('namemax',ctypes.c_uint32), ('owner',ctypes.c_uint32), ('ctime',ctypes.c_uint64),
                    ('filesystem',ctypes.c_char*16), ('mountpoint',ctypes.c_char*90),
                    ('source',ctypes.c_char*90), ('special',ctypes.c_char*90)]
    if ctypes.sizeof(StatfsPrefix) != 408 or StatfsPrefix.fsid.offset != 96 or StatfsPrefix.mountpoint.offset != 136:
        raise ValueError('native OpenBSD statfs prefix has an unknown ABI')
    native = ctypes.CDLL(None, use_errno=True).fstatfs
    native.argtypes, native.restype = [ctypes.c_int, ctypes.c_void_p], ctypes.c_int
    descriptor = open_mount_directory(request['path'])
    try:
        before = mount_root_metadata(os.fstat(descriptor))
        output = ctypes.create_string_buffer(65536)
        if native(descriptor, output) != 0:
            raise ValueError('native OpenBSD descriptor statfs is unavailable')
        value = StatfsPrefix.from_buffer(output)
        fsid = bytes(value.fsid).hex()
        names = {name:bytes(getattr(value,name)).decode('utf-8','strict') for name in ('mountpoint','source','filesystem')}
        if not int(fsid,16) or names['mountpoint'] != request['path'] or any(not item or '\x00' in item for item in names.values()):
            raise ValueError('native OpenBSD statfs identity is absent or not an exact mount')
        current = open_mount_directory(request['path'])
        try:
            if mount_root_metadata(os.fstat(current)) != before or mount_root_metadata(os.fstat(descriptor)) != before:
                raise ValueError('native OpenBSD mount path changed during observation')
        finally:os.close(current)
        guard_owner(request['lock'], **guard_options)
        return {'schema':1,'system':'OpenBSD','fsid':fsid,'readonly':bool(value.flags & 1),'root':before,**names}
    finally:os.close(descriptor)


def administrator_mount_source(*, allow_confirmed_reboot=False):
    functions = [unique_object,reject_constant,load_json,root_path,boot_identity,confirmed_bsd_handoff,guard_owner,
                 open_mount_directory,mount_root_metadata,observe_openbsd_mount]
    source = '\n'.join(inspect.getsource(function) for function in functions)
    return 'import json,sys\n' + f'ALLOW_CONFIRMED_REBOOT={allow_confirmed_reboot!r}\n' + source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('mount observation request exceeds its bound')
 print(json.dumps(observe_openbsd_mount(load_json(raw),allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native mount observation refused'},sort_keys=True))
 raise SystemExit(1)
'''
