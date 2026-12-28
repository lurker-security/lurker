"""Bounded public payload I/O relative to a held, rechecked mount descriptor."""

import errno
import hashlib
import inspect
import os
import platform
import stat
import subprocess
import sys

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import mount_root_metadata
from .mounted_identity import MountGuard


PAYLOAD_DIRECTORY = 'Lurker test payload'
MAX_PAYLOAD_FILE = 4*1024*1024


class PayloadMismatch(ValueError):
    def __init__(self, observation, message='mounted payload differs from the fixed bytes'):
        super().__init__(message)
        self.observation = observation


def appledouble_records(directory, names, expected):
    if platform.system() != 'Darwin':
        return {}
    sidecars = {}
    for name in sorted(names - set(expected)):
        if name.startswith('._') and name[2:] in expected:
            data, record = directory.read(name)
            if len(data) <= 1024 * 1024 and data.startswith(b'\x00\x05\x16\x07'):
                sidecars[name] = record
    return sidecars


def scan_payload_names(descriptor, expected, check_descriptor=None):
    names = set()
    scan = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=descriptor)
    try:
        if check_descriptor is not None:
            check_descriptor(scan)
        if mount_root_metadata(os.fstat(scan)) != expected:
            raise ValueError('payload inventory descriptor differs from its held directory')
        with os.scandir(scan) as entries:
            for entry in entries:
                if len(names) >= 16:
                    raise ValueError('payload directory exceeds its fixed entry bound')
                names.add(entry.name)
        if mount_root_metadata(os.fstat(scan)) != expected:
            raise ValueError('payload inventory descriptor changed during enumeration')
        return names
    finally:
        os.close(scan)


def scan_bsd_fuse(descriptor, expected):
    # BSD FUSE can reuse the directory handle for the same process.
    # Reopen the inherited directory in a separate process for each scan.
    source = 'import json,os,sys\n' + inspect.getsource(mount_root_metadata) + inspect.getsource(scan_payload_names)
    source += '\nprint(json.dumps(sorted(scan_payload_names(int(sys.argv[1]),json.load(sys.stdin)))))\n'
    result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', source, str(descriptor)],
                            input=json_bytes(expected), capture_output=True, pass_fds=(descriptor,), timeout=30)
    if result.returncode != 0 or result.stderr or len(result.stdout) > 65536:
        raise ValueError('BSD FUSE directory inventory did not complete')
    names = load_json(result.stdout)
    if not isinstance(names, list) or len(names) > 16 or any(not isinstance(name, str) for name in names):
        raise ValueError('BSD FUSE directory inventory is malformed')
    return set(names)


def payload_file_record(info):
    return mount_root_metadata(info)|{'links':info.st_nlink,'bytes':info.st_size,
                                     'mtime_ns':info.st_mtime_ns,'ctime_ns':info.st_ctime_ns}


def _read_syscall(stage, call, *args, **kwargs):
    """Identify the failing syscall without retrying or changing its exception type."""
    try:
        return call(*args, **kwargs)
    except OSError as error:
        error.payload_read_stage = stage
        raise


def payload_name(name):
    if not isinstance(name,str) or not name or name in {'.','..'} or '/' in name or any(ord(c)<32 for c in name):
        raise ValueError('payload entry requires one fixed filename')
    return name


def sync_directory(guard, descriptor):
    try:
        os.fsync(descriptor)
    except OSError as error:
        mount = guard.expected
        if (error.errno != errno.EINVAL or descriptor != guard.descriptor
                or (mount['system'], mount.get('filesystem')) != ('DragonFly', 'msdos')):
            raise
        # DragonFly msdosfs flushes the FAT but rejects the VROOT entry.
        # Require a complete sync on the same mount through the payload directory.
        with PayloadDirectory(guard) as payload:
            payload.sync()
        return dict(synced=True, root_errno=error.errno, method='msdos-payload-directory')


class PayloadDirectory:
    def __init__(self, guard, create=False):
        if not isinstance(guard,MountGuard) or type(create) is not bool:
            raise ValueError('payload I/O requires its native mount guard')
        self.guard,self.descriptor = guard,None
        guard.check(writable=create)
        if create:
            os.mkdir(PAYLOAD_DIRECTORY,0o700,dir_fd=guard.descriptor)
        before=os.stat(PAYLOAD_DIRECTORY,dir_fd=guard.descriptor,follow_symlinks=False)
        if not stat.S_ISDIR(before.st_mode):
            raise ValueError('payload directory is not an ordinary directory')
        self.descriptor=os.open(PAYLOAD_DIRECTORY,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=guard.descriptor)
        try:
            self.original=mount_root_metadata(before)
            self.check(writable=create)
        except BaseException:
            self.close()
            raise

    def check(self, writable=False):
        if self.descriptor is None:
            raise ValueError('payload directory descriptor is closed')
        self.guard.check_descriptor(self.descriptor,writable)
        current=mount_root_metadata(os.fstat(self.descriptor))
        named=mount_root_metadata(os.stat(PAYLOAD_DIRECTORY,dir_fd=self.guard.descriptor,follow_symlinks=False))
        if current != self.original or named != self.original:
            raise ValueError('payload directory no longer has its original inode identity')
        return current

    def names(self):
        self.check()
        native = self.guard.expected['system'], self.guard.expected.get('filesystem')
        if native in {('FreeBSD', 'fusefs'), ('DragonFly', 'fuse')}:
            names = scan_bsd_fuse(self.descriptor, self.original)
        else:
            names = scan_payload_names(self.descriptor, self.original, self.guard.check_descriptor)
        self.check()
        return names

    def _open_regular(self, name, flags):
        payload_name(name)
        before = _read_syscall('lookup', os.stat, name, dir_fd=self.descriptor, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0<=before.st_size<=MAX_PAYLOAD_FILE:
            raise ValueError('payload entry is not one bounded regular inode')
        descriptor = _read_syscall('open', os.open, name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                   dir_fd=self.descriptor)
        try:
            named = payload_file_record(before)
            held = payload_file_record(_read_syscall('fstat-opened', os.fstat, descriptor))
            if held != named:
                raise PayloadMismatch({'path_before_open': named, 'descriptor_after_open': held},
                                      'payload entry changed while it was opened')
            self.guard.check_descriptor(descriptor,bool(flags & os.O_RDWR))
            return descriptor,named
        except BaseException:
            os.close(descriptor)
            raise

    def read(self, name, *, after_rename=False):
        self.check()
        descriptor,before=self._open_regular(name,os.O_RDONLY)
        try:
            first_data = None
            for attempt in range(2):
                chunks,offset=[],0
                while offset<=before['bytes']:
                    packet = _read_syscall('pread', os.pread, descriptor, min(65536, before['bytes']+1-offset), offset)
                    if not packet:break
                    chunks.append(packet)
                    offset+=len(packet)
                data=b''.join(chunks)
                named = payload_file_record(_read_syscall('stat-after-read', os.stat, name,
                                                           dir_fd=self.descriptor, follow_symlinks=False))
                held = payload_file_record(_read_syscall('fstat-after-read', os.fstat, descriptor))
                self.guard.check_descriptor(descriptor)
                self.check()
                same_content = first_data is None or data == first_data
                if len(data) == before['bytes'] and held == named == before and same_content:
                    return data,before|{'sha256':hashlib.sha256(data).hexdigest()}

                # The Linux Cryptomator mount can replace a cached modification
                # time with the backing filesystem's coarser value on the first read.
                mount = self.guard.expected
                filesystem = (mount['system'], mount.get('filesystem'))
                cryptomator_refresh = (filesystem == ('Linux', 'fuse.fuse-nio-adapter')
                                       and held['mtime_ns'] < before['mtime_ns']
                                       and held == before | {'mtime_ns': held['mtime_ns']})
                # UFS can publish the rename's change time during the first read.
                ufs_refresh = (after_rename and filesystem == ('FreeBSD', 'ufs')
                               and held['ctime_ns'] > before['ctime_ns']
                               and held == before | {'ctime_ns': held['ctime_ns']})
                refreshed = len(data) == before['bytes'] and held == named and (cryptomator_refresh or ufs_refresh)
                if attempt or not refreshed:
                    observation = {'before': before, 'descriptor_after': held, 'path_after': named,
                                   'observed_bytes': len(data)}
                    if attempt:
                        observation['repeated_bytes_match'] = same_content
                    raise PayloadMismatch(observation, 'payload entry changed during its byte observation')
                first_data, before = data, held
        finally:
            _read_syscall('close', os.close, descriptor)

    def _write(self, descriptor, data):
        pending=memoryview(data)
        while pending:
            count=os.write(descriptor,pending[:65536])
            if count<=0:
                raise ValueError('payload write did not advance')
            pending=pending[count:]
        os.fsync(descriptor)
        self.guard.check_descriptor(descriptor,True)

    def create(self, name, data, *, mtime_ns=None):
        payload_name(name)
        if type(data) is not bytes or len(data)>MAX_PAYLOAD_FILE:
            raise ValueError('payload creation exceeds its fixed byte bound')
        self.check(True)
        descriptor=os.open(name,os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,0o600,dir_fd=self.descriptor)
        try:
            self.guard.check_descriptor(descriptor,True)
            self._write(descriptor,data)
            if mtime_ns is not None:
                os.utime(descriptor, ns=(os.fstat(descriptor).st_atime_ns, mtime_ns))
                os.fsync(descriptor)
        finally:os.close(descriptor)
        observed,record=self.read(name)
        if observed != data:
            raise ValueError('created payload bytes differ from the fixed input')
        if mtime_ns is not None and record['mtime_ns'] != mtime_ns:
            raise PayloadMismatch({'requested_mtime_ns': mtime_ns, 'observed_mtime_ns': record['mtime_ns']},
                                  'namespace fixture did not retain its fixed modification time')
        self.check(True)
        return record|{'file_synced':True}

    def append(self, name, data, original):
        if type(data) is not bytes or len(data)>MAX_PAYLOAD_FILE:
            raise ValueError('payload append exceeds its fixed byte bound')
        self.check(True)
        descriptor,before=self._open_regular(name,os.O_RDWR)
        try:
            expected={key:value for key,value in original.items() if key!='sha256'}
            if json_bytes(before) != json_bytes(expected) or before['bytes']+len(data)>MAX_PAYLOAD_FILE:
                raise ValueError('payload append no longer owns the verified original inode')
            if os.lseek(descriptor,0,os.SEEK_END) != before['bytes']:
                raise ValueError('payload append found a changed original length')
            self._write(descriptor,data)
            after=payload_file_record(os.fstat(descriptor))
            if after['bytes'] != before['bytes']+len(data) or (after['device'],after['inode'],after['links']) != (before['device'],before['inode'],1):
                raise ValueError('payload append changed its inode or expected length')
        finally:os.close(descriptor)
        self.check(True)
        return after|{'file_synced':True}

    def sync(self, root=False):
        self.check(True)
        result = sync_directory(self.guard, self.guard.descriptor if root else self.descriptor)
        self.check(True)
        return result

    def close(self):
        if self.descriptor is not None:
            os.close(self.descriptor)
            self.descriptor=None

    def __enter__(self):return self

    def __exit__(self,*args):self.close()
