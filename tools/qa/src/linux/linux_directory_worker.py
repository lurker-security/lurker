"""Keep the Linux R03 SQLite writer and the backend process handle in the executor."""

import os
import select
import signal
import subprocess

from lurker_lab.common.linux_process_birth import linux_proc_bytes, linux_process_stat
from lurker_lab.common.records import atomic_json, load_json
from .linux_process_identity import decode_linux_process_status


def interrupt_backend(binding, uid, owned):
    """Check the recorded process on both sides of the pidfd open."""
    worker = binding['worker']
    pid = worker['pid']
    if type(pid) is not int or pid <= 1 or pid in (os.getpid(), os.getppid()) or not 0 < uid == os.geteuid():
        raise ValueError('Invalid backend process or login')

    def verify():
        current = linux_process_stat(pid)
        credentials = decode_linux_process_status(linux_proc_bytes(pid, 'status'), pid)
        if (str(current['start_ticks']) != worker['birth'] or credentials['uids'] != [uid] * 4
                or current['ppid'] != binding['monitor']['pid'] or not owned()):
            raise ValueError('The original backend or session changed')

    verify()
    descriptor = os.pidfd_open(pid)
    try:
        verify()
        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        if not select.select([descriptor], [], [], 15)[0]:
            raise ValueError('The original backend did not exit')
    finally:
        os.close(descriptor)
    return int(signal.SIGKILL)


def interrupt_with_writer(fixture, binding, mount):
    """Keep the committed WAL open until the executor observes the backend exit."""
    def owned():
        return fixture.observe_mount() == mount and fixture.session_binding() == binding

    if not owned():
        raise ValueError('The original mount or session changed before the SQLite write')
    case = fixture.case
    work = case.work / 'fault-sqlite'
    work.mkdir(mode=0o700)
    argv = [fixture.inputs.tools['python'], '-I', '-S', '-B', str(fixture.script),
            '--sqlite-worker', str(fixture.point)]
    atomic_json(work / 'intent.json', dict(argv=argv, mount=mount))
    # Pin the verified mount as the writer's working directory.
    process = subprocess.Popen(argv, cwd=fixture.point, env=fixture.environment, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        atomic_json(work / 'writer.json', dict(pid=process.pid, birth=linux_process_stat(process.pid)['start_ticks']))
        if not select.select([process.stdout], [], [], 45)[0]:
            raise ValueError('The SQLite writer did not confirm the commit')
        sizes = load_json(os.read(process.stdout.fileno(), 8192))
        if (not isinstance(sizes, dict) or set(sizes) != {'durable data', 'profile.sqlite', 'profile.sqlite-wal', 'profile.sqlite-shm'}
                or any(type(size) is not int or size <= 0 for size in sizes.values()) or sizes['durable data'] != 8192):
            raise ValueError('The SQLite writer did not report the committed files')
        case.add_evidence('fault-sqlite-commit', dict(sizes=sizes, pid=process.pid))
        return interrupt_backend(binding, fixture.identity.uid, lambda: process.poll() is None and owned())
    finally:
        # EOF lets the writer exit without a checkpoint on a dead FUSE mount.
        process.stdin.close()
        process.stdout.close()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired as error:
                case.retained.append(dict(kind='case-process', pid=process.pid, reason='timeout'))
                raise ValueError('The SQLite writer is still active') from error
        result = {'pid': process.pid, 'exit': process.returncode, 'retained': False}
        atomic_json(work / 'result.json', result)
        case.add_evidence('fault-sqlite-exit', result)
        if process.returncode:
            raise ValueError('The SQLite writer did not exit normally')
