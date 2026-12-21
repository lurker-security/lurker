"""Read the native DragonFly mount FSID under the original fixture lock."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, confirmed_pkg_handoff, guard_owner, root_path


DRAGONFLY_FIXTURE_BASE = '/var/db/lurker/lab/dfly-storage'
DRAGONFLY_ENCRYPTED_FUSE = ('ext4', 'exfat', 'ntfs')
DRAGONFLY_FUSE_LABEL_PREFIX = '/var/run/lurker-run/0/bsd/fuse-'
DRAGONFLY_LUKS1_MOUNTS = {'ufs1': ('ufs', ''), 'hammer2': ('hammer2', '@DATA'),
                        **{filesystem: ('fuse', '') for filesystem in DRAGONFLY_ENCRYPTED_FUSE}}
DRAGONFLY_VERACRYPT_MOUNTS = {None: 'hammer2', 'ufs1': 'ufs', 'fat32': 'msdos',
                            **{filesystem: 'fuse' for filesystem in DRAGONFLY_ENCRYPTED_FUSE}}
DRAGONFLY_VERACRYPT_PROVIDER = r'/dev/mapper/lurker_vc_[0-9]+_[0-9]+_[0-9]+'


def read_dragonfly_mount(path):
    import ctypes
    import os
    import platform

    if (os.geteuid() != 0 or platform.system() != 'DragonFly' or platform.machine() != 'x86_64'
            or ctypes.sizeof(ctypes.c_long) != 8):
        raise ValueError('DragonFly native descriptor observation requires its administrator and ABI')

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
    descriptor = open_mount_directory(path)
    try:
        before = mount_root_metadata(os.fstat(descriptor))
        output = ctypes.create_string_buffer(65536)
        if native(descriptor, output) != 0:
            raise ValueError('DragonFly administrator descriptor statfs is unavailable')
        value = Statfs.from_buffer(output)
        names = {name: bytes(getattr(value, name)).decode('utf-8', 'strict') for name in ('mountpoint', 'source', 'filesystem')}
        fsid = bytes(value.fsid).hex()
        if not int(fsid, 16) or names['mountpoint'] != path:
            raise ValueError('DragonFly administrator statfs did not identify the exact mount')
        current = open_mount_directory(path)
        try:
            if mount_root_metadata(os.fstat(current)) != before or mount_root_metadata(os.fstat(descriptor)) != before:
                raise ValueError('DragonFly mounted directory changed during administrator observation')
        finally:
            os.close(current)
        return {'schema': 1, 'system': 'DragonFly', 'fsid': fsid, 'readonly': bool(value.flags & 1), 'root': before, **names}
    finally:
        os.close(descriptor)


def observe_dragonfly_mount(request, *, filesystem='ufs1', allow_confirmed_reboot=False):
    import re

    if (filesystem not in DRAGONFLY_LUKS1_MOUNTS
            or not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'path'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['path'] != f'{DRAGONFLY_FIXTURE_BASE}/{request["transaction"]}/mnt'):
        raise ValueError('DragonFly mount observation requires its assigned native fixture')
    guard_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    owner = guard_owner(request['lock'], **guard_options)
    current = read_dragonfly_mount(request['path'])
    native_type, suffix = DRAGONFLY_LUKS1_MOUNTS[filesystem]
    prefix = DRAGONFLY_FUSE_LABEL_PREFIX if filesystem in DRAGONFLY_ENCRYPTED_FUSE else '/dev/mapper/'
    provider = re.escape(prefix) + r'lurker_luks1_[0-9]+_[0-9]+_[0-9]+' + suffix
    if (current['filesystem'] != native_type or current['readonly'] or current['root']['uid'] != owner['uid']
            or re.fullmatch(provider, current['source']) is None):
        raise ValueError('DragonFly administrator statfs does not identify the original writable LUKS1 mount')
    guard_owner(owner, **guard_options)
    return current


def observe_dragonfly_veracrypt_mount(request, *, case_id='Y01', filesystem=None, allow_confirmed_reboot=False):
    import re

    parent = '/var/tmp' if case_id == 'V10' else '/tmp/lurker'
    if (case_id not in {'V01', 'V10', 'Y01', 'Y02'} or filesystem not in DRAGONFLY_VERACRYPT_MOUNTS
            or (filesystem is not None and case_id != 'V01')
            or (allow_confirmed_reboot and case_id != 'V10')
            or not isinstance(request, dict) or set(request) != {'schema', 'lock', 'path'}
            or type(request['schema']) is not int or request['schema'] != 1 or not isinstance(request['path'], str)
            or re.fullmatch(rf'{parent}/lurker-{case_id.lower()}-[a-z0-9_]{{8}}/mnt', request['path']) is None):
        raise ValueError('The VeraCrypt mount observation requires its assigned native fixture')
    options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    owner = guard_owner(request['lock'], **options)
    if owner['host_id'] != 'dragonflybsd':
        raise ValueError('The VeraCrypt mount observation requires the original DragonFly lock')
    current = read_dragonfly_mount(request['path'])
    native_type = DRAGONFLY_VERACRYPT_MOUNTS[filesystem]
    provider = dragonfly_veracrypt_mount_pattern(filesystem)
    if (current['filesystem'] != native_type or current['readonly'] or current['root']['uid'] != owner['uid']
            or re.fullmatch(provider, current['source']) is None):
        raise ValueError('Native statfs does not identify the original login-user VeraCrypt mount')
    guard_owner(owner, **options)
    return current


def dragonfly_veracrypt_mount_pattern(filesystem):
    import re

    if filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        return re.escape(DRAGONFLY_FUSE_LABEL_PREFIX) + DRAGONFLY_VERACRYPT_PROVIDER.removeprefix('/dev/mapper/')
    return DRAGONFLY_VERACRYPT_PROVIDER + (r'(?:@DATA)?' if filesystem is None else '')


def dragonfly_veracrypt_mapper(source, filesystem):
    import re

    if re.fullmatch(dragonfly_veracrypt_mount_pattern(filesystem), source) is None:
        raise ValueError('DragonFly VeraCrypt mount does not name its mapped provider')
    if filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        return '/dev/mapper/' + source.removeprefix(DRAGONFLY_FUSE_LABEL_PREFIX)
    return source.removesuffix('@DATA')


def administrator_dragonfly_mount_source(*, veracrypt=False, case_id='Y01', filesystem=None,
                                        allow_confirmed_reboot=False):
    if case_id not in ({'V01', 'V10', 'Y01', 'Y02'} if veracrypt else {'V01', 'Y01', 'Y02'}):
        raise ValueError('DragonFly mount observation requires an assigned native case')
    observer = observe_dragonfly_veracrypt_mount if veracrypt else observe_dragonfly_mount
    if veracrypt:
        if filesystem not in DRAGONFLY_VERACRYPT_MOUNTS or (filesystem is not None and case_id != 'V01'):
            raise ValueError('DragonFly VeraCrypt requires an assigned native case')
        options = f', case_id={case_id!r}, filesystem={filesystem!r}'
    else:
        filesystem = 'ufs1' if filesystem is None else filesystem
        if filesystem not in DRAGONFLY_LUKS1_MOUNTS:
            raise ValueError('DragonFly LUKS1 requires an assigned native filesystem')
        options = f', filesystem={filesystem!r}'
    if allow_confirmed_reboot:
        if (veracrypt and case_id != 'V10') or (not veracrypt and filesystem != 'ufs1'):
            raise ValueError('DragonFly reboot observation requires its assigned native filesystem')
        options += ', allow_confirmed_reboot=True'
    functions = (unique_object, reject_constant, load_json, root_path, boot_fields, boot_matches,
                 confirmed_pkg_handoff, guard_owner,
                 open_mount_directory, mount_root_metadata, read_dragonfly_mount, dragonfly_veracrypt_mount_pattern, observer)
    source = '\n'.join(inspect.getsource(function) for function in functions)
    constants = (f'DRAGONFLY_FIXTURE_BASE={DRAGONFLY_FIXTURE_BASE!r}\n'
                 f'DRAGONFLY_ENCRYPTED_FUSE={DRAGONFLY_ENCRYPTED_FUSE!r}\n'
                 f'DRAGONFLY_FUSE_LABEL_PREFIX={DRAGONFLY_FUSE_LABEL_PREFIX!r}\n'
                 f'DRAGONFLY_LUKS1_MOUNTS={DRAGONFLY_LUKS1_MOUNTS!r}\n'
                 f'DRAGONFLY_VERACRYPT_MOUNTS={DRAGONFLY_VERACRYPT_MOUNTS!r}\n'
                 f'DRAGONFLY_VERACRYPT_PROVIDER={DRAGONFLY_VERACRYPT_PROVIDER!r}\n')
    return 'import json,sys\n' + constants + source + f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly mount observation request exceeds its bound')
 print(json.dumps({observer.__name__}(load_json(raw){options}),sort_keys=True,allow_nan=False))
except Exception as error:
 print(json.dumps({{'schema':1,'state':'refused','error_type':type(error).__name__}},sort_keys=True))
 raise SystemExit(1)
'''
