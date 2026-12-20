"""Keep the C07 SQLite writer open across FSKit loss in a private process."""

from contextlib import closing, contextmanager
import hashlib
import os
from pathlib import Path
import platform
import select
import stat
import subprocess
import sys

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.storage.mount_probe import NativeMountProbe
from lurker_lab.suites.storage.mounted_identity import MountGuard


PAYLOAD = hashlib.shake_256(b'Lurker C07 committed record').digest(8192)
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


def checked_file(guard, name, write=False):
    guard.check(writable=write)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=guard.descriptor)
    try:
        guard.check_descriptor(fd, writable=write)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
            raise ValueError('C07 record is not a private regular file')
        return os.fdopen(fd, 'wb' if write else 'rb')
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def records(guard, phase):
    import sqlite3

    if phase not in ('commit', 'recover'):
        raise ValueError('unexpected C07 phase')
    write = phase == 'commit'
    with checked_file(guard, 'durable record', write) as stream:
        if write:
            stream.write(PAYLOAD)
            stream.flush()
            os.fsync(stream.fileno())
            data = PAYLOAD
        else:
            data = stream.read(len(PAYLOAD) + 1)
    database = Path(guard.path) / 'profile.sqlite'
    with checked_file(guard, database.name, write):
        pass
    for suffix in ('-wal', '-shm', '-journal'):
        if os.path.lexists(str(database) + suffix):
            if write:
                raise ValueError('C07 database is not fresh')
            with checked_file(guard, database.name + suffix):
                pass
    guard.check(writable=True)
    with closing(sqlite3.connect(database.as_uri() + '?mode=rw', uri=True)) as db:
        if write:
            if db.execute('PRAGMA journal_mode=WAL').fetchone() != ('wal',):
                raise ValueError('C07 requires SQLite WAL mode')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA wal_autocheckpoint=0')
            db.execute('CREATE TABLE committed (value BLOB)')
            db.execute('INSERT INTO committed VALUES (?)', (PAYLOAD,))
            db.commit()
            for name in (database.name, database.name + '-wal'):
                with checked_file(guard, name) as stream:
                    if not os.fstat(stream.fileno()).st_size:
                        raise ValueError('C07 requires a durable database and WAL')
                    os.fsync(stream.fileno())
            os.fsync(guard.descriptor)
        if (db.execute('PRAGMA integrity_check').fetchmany(2) != [('ok',)]
                or db.execute('SELECT value FROM committed').fetchmany(2) != [(PAYLOAD,)] or data != PAYLOAD):
            raise ValueError('committed file or SQLite data changed')
        guard.check()
        yield hashlib.sha256(data).hexdigest()


def child(request):
    mount, phase = request['mount'], request['phase']
    point = Path.cwd() / 'payload/plain/mount'
    if (platform.system() != 'Darwin' or str(point) != mount['mountpoint']
            or mount['filesystem'] != 'fuse-t' or mount['readonly'] is not False):
        raise ValueError('C07 requires the original writable FSKit mount')
    with MountGuard(str(point), mount, os.getuid(), probe=NativeMountProbe(request['compiled'])) as guard:
        with records(guard, phase) as digest:
            os.write(1, digest.encode('ascii'))
            if phase == 'commit':
                # Keep the WAL live until the owner releases the pipe. Avoid
                # touching SQLite shared memory on a lost filesystem.
                sys.stdin.buffer.read(1)
                os._exit(0)


@contextmanager
def fence_payload(lifecycle, phase):
    case, inputs = lifecycle.case, lifecycle.inputs
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('C07 worker differs from the frozen suite archive')
    request = {'phase': phase, 'mount': lifecycle.volume, 'compiled': lifecycle.compiled}
    program = ('import sys;sys.path.insert(0,sys.argv[1]);'
               'from lurker_lab.common.records import load_json;'
               'from lurker_lab.suites.macos.macos_fence_payload import child;child(load_json(sys.argv[2].encode()))')
    argv = [inputs.tools['python'], '-I', '-S', '-B', '-c', program, str(inputs.tools_archive),
            json_bytes(request).decode('utf-8')]
    process = subprocess.Popen(argv, cwd=case.work, env=lifecycle.environment, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    signature = ''
    try:
        signature = process_identity(process.pid)
        if not select.select([process.stdout], [], [], 90)[0]:
            raise TimeoutError('C07 payload acknowledgement timed out')
        digest = os.read(process.stdout.fileno(), 65).decode('ascii')
        case.add_evidence(phase + '-record', {'file_sha256': digest, 'sqlite_row_matches': digest == DIGEST,
                                            'pid': process.pid, 'signature': signature})
        if digest != DIGEST or (phase == 'commit' and (not signature or process.poll() is not None)):
            raise ValueError('missing C07 file and SQLite acknowledgement')
        yield process
    finally:
        process.stdin.close()
        process.stdout.close()
        try:
            code = process.wait(timeout=15)
        except subprocess.TimeoutExpired as error:
            case.retained.append({'kind': 'process', 'pid': process.pid, 'signature': signature,
                                  'operation': str(case.work), 'reason': 'timeout'})
            raise TimeoutError('C07 payload is still active') from error
    if code != 0:
        raise ValueError('C07 payload did not complete normally')
