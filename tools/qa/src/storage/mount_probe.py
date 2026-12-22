"""Compile and use the bounded native BSD/Apple descriptor observer unprivileged."""

import ctypes
import hashlib
import os
from pathlib import Path
import platform
import re
import stat
import sys

from lurker_lab.common.assets import asset_bytes
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory


NATIVE_MOUNT_SYSTEMS = {'FreeBSD','DragonFly','NetBSD','OpenBSD','Darwin'}


def library_record(path, *, sync=False):
    path = Path(path)
    if path != path.resolve(strict=True):
        raise ValueError('native mount observer library is not canonical')
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        raise ValueError('native mount observer requires its private build directory')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1
                or before.st_mode & 0o7022 or not 0 < before.st_size <= 16*1024*1024):
            raise ValueError('native mount observer library has an unsafe file identity')
        def stable(info):
            return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,
                    info.st_size,info.st_mtime_ns,info.st_ctime_ns)
        if sync:
            os.fsync(descriptor)
            synced = os.fstat(descriptor)
            if stable(before)[:-1] != stable(synced)[:-1] or synced.st_ctime_ns < before.st_ctime_ns:
                raise ValueError('native mount observer library changed during sync')
            before = synced
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            digest = hashlib.file_digest(stream,'sha256').hexdigest()
        if stable(before) != stable(os.fstat(descriptor)) or stable(before) != stable(path.lstat()):
            raise ValueError('native mount observer library changed during observation')
        return {'sha256':digest,'device':before.st_dev,'inode':before.st_ino,'bytes':before.st_size,
                'mode':before.st_mode,'uid':before.st_uid,'gid':before.st_gid,
                'mtime_ns':before.st_mtime_ns,'ctime_ns':before.st_ctime_ns}
    finally:os.close(descriptor)


def compile_mount_probe(directory, compiler, query):
    system = platform.system()
    if os.geteuid() == 0 or system not in NATIVE_MOUNT_SYSTEMS or not Path(compiler).is_absolute():
        raise ValueError('native mount observer must compile as the selected native login user')
    directory = Path(directory)
    if not directory.is_absolute() or directory.parent != directory.parent.resolve(strict=True):
        raise ValueError('native mount observer build path is not canonical')
    directory.mkdir(mode=0o700)
    source = asset_bytes('_assets/mount-probe.c')
    target, library = directory/'mount-probe.c', directory/'mount-probe.so'
    descriptor = os.open(target,os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,0o600)
    with os.fdopen(descriptor,'wb') as stream:
        stream.write(source)
        stream.flush()
        os.fsync(stream.fileno())
    source_identity = library_record(target)
    argv = [compiler,'-Wall','-Wextra','-Werror','-dynamiclib' if system=='Darwin' else '-shared',
            '-fPIC',str(target),'-o',str(library)]
    result = query(argv)
    if type(result.get('exit')) is not int or result['exit'] != 0 or result.get('stderr'):
        raise ValueError('native mount observer compilation did not complete without diagnostics')
    if library_record(target) != source_identity or source_identity['sha256'] != hashlib.sha256(source).hexdigest():
        raise ValueError('native mount observer source changed during compilation')
    observed = library_record(library, sync=system == 'FreeBSD')
    return {'system':system,'library':str(library),'library_sha256':observed['sha256'],
            'source_sha256':hashlib.sha256(source).hexdigest(),'argv':argv}


def case_mount_probe(case, compiler, environment, *, after_reboot=False):
    prefix = 'reboot-' if after_reboot else ''

    def query(argv):
        result = case.operation(prefix + 'compile-native-mount-probe', argv, case.work, environment, timeout_seconds=60)
        return result | {'stderr': Path(result['log']).read_text().strip()}

    compiled = compile_mount_probe(case.work / (prefix + 'mount-probe'), compiler, query)
    case.add_evidence(prefix + 'mount-observer', compiled)
    return compiled, NativeMountProbe(compiled)


class NativeMountProbe:
    def __init__(self, compiled, openbsd_authority=None, *, dragonfly_authority=None):
        if os.geteuid() == 0 or platform.system() not in NATIVE_MOUNT_SYSTEMS or compiled['system'] != platform.system():
            raise ValueError('native descriptor observer requires its native login-user runtime')
        source = asset_bytes('_assets/mount-probe.c')
        if compiled.get('source_sha256') != hashlib.sha256(source).hexdigest():
            raise ValueError('native mount observer source differs from the frozen suite')
        self.library = Path(compiled['library'])
        before = library_record(self.library)
        if before['sha256'] != compiled['library_sha256']:
            raise ValueError('native mount observer differs from its compiled digest')
        self.module = ctypes.CDLL(str(self.library))
        self.original = library_record(self.library)
        # FreeBSD can advance ctime on the first load. Pin the loaded file
        # before any grant. All later calls require the complete record.
        if compiled['system'] == 'FreeBSD' and self.original['ctime_ns'] > before['ctime_ns']:
            before['ctime_ns'] = self.original['ctime_ns']
        if self.original != before:
            raise ValueError('native mount observer library changed during load')
        self.function = self.module.lurker_lab_mount_probe
        self.function.argtypes = [ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t]
        self.function.restype = ctypes.c_int
        self.openbsd_authority = openbsd_authority
        self.dragonfly_authority = dragonfly_authority

    def _check_runtime(self):
        if os.geteuid() == 0 or library_record(self.library) != self.original:
            raise ValueError('native mount observer runtime or library changed')

    def mount_present(self, path):
        self._check_runtime()
        if not isinstance(path, str) or not path.startswith('/') or '\0' in path:
            raise ValueError('cached mount observation requires an absolute target')
        read = self.module.lurker_lab_mount_present
        read.argtypes = [ctypes.c_char_p]
        read.restype = ctypes.c_int
        observed = read(os.fsencode(path))
        if observed not in {0, 1}:
            raise ValueError('cached native mount observation is unavailable or ambiguous')
        return observed == 1

    def process(self, pid):
        self._check_runtime()
        if platform.system() not in {'FreeBSD', 'NetBSD', 'OpenBSD'} or type(pid) is not int or not 1 < pid < 2**31:
            raise ValueError('native process observation requires an admitted platform and PID')
        read = self.module.lurker_lab_process_probe
        read.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
        read.restype = ctypes.c_int
        result = ctypes.create_string_buffer(1024)
        if read(pid, result, len(result)) != 0:
            raise ValueError('kernel process identity is unavailable')
        value = load_json(result.value)
        if value == {'absent': True}:
            return value
        if (not isinstance(value, dict) or value.get('pid') != pid or value.get('zombie') is not False
                or any(type(value.get(name)) is not int for name in ('pid', 'ppid', 'uid', 'ruid', 'svuid', 'birth_sec', 'birth_usec'))):
            raise ValueError('kernel process observation did not identify the assigned process')
        return value

    def _observe(self, descriptor, root=None, path=None):
        self._check_runtime()
        system, before = platform.system(), mount_root_metadata(os.fstat(descriptor))
        output = ctypes.create_string_buffer(65536)
        if self.function(descriptor,output,len(output)) != 0:
            raise ValueError('native descriptor mount observation is unavailable')
        value = load_json(output.value)
        required = {'held_fsid','table_fsid','source','mountpoint','filesystem','readonly'}
        if (not isinstance(value, dict) or set(value) != required or type(value['readonly']) is not bool
                or any(not isinstance(value[name],str) or not value[name] or any(c in value[name] for c in '\x00\r\n')
                       for name in ('source','mountpoint','filesystem'))
                or any(not isinstance(value[name],str) or re.fullmatch('[a-f0-9]{16}',value[name]) is None
                       for name in ('held_fsid','table_fsid'))):
            raise ValueError('native descriptor mount identity is malformed or not an exact mount')
        if path is not None and value['mountpoint'] != path:
            raise ValueError('native descriptor is not an exact mount')
        held, table = value['held_fsid'], value['table_fsid']
        authority, fsid = 'descriptor', held
        if not int(held,16) or held != table:
            administrator = {'OpenBSD': self.openbsd_authority,
                             'DragonFly': getattr(self, 'dragonfly_authority', None)}.get(system)
            if (system == 'DragonFly' and not int(held,16) and int(table,16)
                    and int.from_bytes(bytes.fromhex(table)[:4],sys.byteorder) == before['device'] & 0xffffffff):
                authority, fsid = 'cached-device-match', table
            elif administrator is not None and not int(held,16) and (system == 'DragonFly' or not int(table,16)):
                observation = administrator(value['mountpoint'])
                if (not isinstance(observation,dict) or type(observation.get('schema')) is not int or observation['schema'] != 1
                        or observation.get('system') != system
                        or json_bytes(observation.get('root')) != json_bytes(before if root is None else root)
                        or any(type(observation.get(name)) is not type(value[name]) or observation[name] != value[name]
                               for name in ('mountpoint','source','filesystem','readonly'))
                        or not isinstance(observation.get('fsid'),str) or re.fullmatch('[a-f0-9]{16}',observation['fsid']) is None
                        or not int(observation['fsid'],16) or (int(table,16) and table != observation['fsid'])):
                    raise ValueError('native administrator FSID does not match the held descriptor')
                authority, fsid = 'administrator', observation['fsid']
            else:
                raise ValueError('positive native descriptor FSID is unavailable or inconsistent')
        if mount_root_metadata(os.fstat(descriptor)) != before:
            raise ValueError('native descriptor changed during mount observation')
        return {'schema':1,'system':system,'namespace':None,'mount_id':'fsid:'+fsid,'fsid_authority':authority,
                'root':before,**{name:value[name] for name in ('source','mountpoint','filesystem','readonly')}}

    def identity(self, path, descriptor):
        observed = self._observe(descriptor,path=path)
        if observed['mountpoint'] != path:
            raise ValueError('native descriptor is not an exact mount')
        current = open_mount_directory(path)
        try:
            if mount_root_metadata(os.fstat(current)) != observed['root'] or mount_root_metadata(os.fstat(descriptor)) != observed['root']:
                raise ValueError('native mounted path no longer matches its held descriptor')
        finally:os.close(current)
        return observed

    def read_mount(self, path):
        descriptor = open_mount_directory(path)
        try:
            return self.identity(path, descriptor)
        finally:
            os.close(descriptor)

    def same_mount(self, descriptor, expected):
        observed = self._observe(descriptor,expected['root'],expected['mountpoint'])
        fields = ('schema','system','namespace','mount_id','fsid_authority','source','mountpoint','filesystem','readonly')
        if (json_bytes({name:observed[name] for name in fields}) != json_bytes({name:expected[name] for name in fields})
                or observed['root']['device'] != expected['root']['device']):
            raise ValueError('payload descriptor belongs to a different native mount')
        return observed
