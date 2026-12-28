"""Recover only the explicitly interrupted, registered FreeBSD Cryptomator worker."""

import re

from lurker_lab.common.assets import asset_bytes


def interrupted_worker(target, case, work, evidence, mount, terminal, backing):
    binding = evidence('R03', 'fault-worker').copy()
    command = evidence('R03', 'fault-close-cli-command')
    if (case['key'] != 'freebsd/R03/cryptomator/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
            or case['reason'] != 'assertion' or case['steps'][-1]['status'] != 'FAIL'
            or [s['id'] for s in case['steps'][-3:]] != ['fault-target-exited', 'fault-close-reported', 'fault-session-removed']
            or any(s['status'] != 'PASS' for s in case['steps'][:-1])
            or binding.pop('signal') != 9 or binding['source'] != backing['directory']['path'] + '/vault'
            or not binding['name'].startswith(f"session-{terminal['process']['pid']}-")
            or binding['mountpoint'] != mount['mountpoint'] or mount['system'] != 'FreeBSD' or mount['readonly'] is not False
            or mount['filesystem'] != 'fusefs' or mount['fsid_authority'] != 'descriptor'
            or not re.fullmatch('lurker-cryptomator-[a-f0-9]{32}', mount['source'])
            or not re.fullmatch('fsid:[a-f0-9]{16}', mount['mount_id']) or not int(mount['mount_id'][5:], 16)
            or command['argv'] != ['/usr/local/bin/lurker', 'unmount', '--method', 'cryptomator', binding['source']]
            or command['status'] != 'completed' or command['exit'] != 1 or command['retained'] is not False
            or command['log'] != str(work / 'fault-close-cli/observed.log')
            or evidence('B06', 'package-probe-observation')['candidate_processes'] != []
            or mount['root']['uid'] != target.identity.uid):
        raise ValueError('The FreeBSD worker interruption does not identify a registered dead mount.')
    return dict(binding=binding, command=command, helper=asset_bytes('suites/native/freebsd-crash-release.c').decode('ascii'))


def crash_probe(fixture, helper):
    """Compile against this kernel's headers as the login account, outside the frozen tools."""
    import ctypes
    from lurker_lab.common.records import atomic_bytes
    from lurker_lab.suites.storage.mount_probe import library_record

    case = fixture.case
    source, library = case.work / 'release.c', case.work / 'release.so'
    atomic_bytes(source, helper.encode('ascii'))
    argv = ['/usr/bin/cc', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', str(source), '-o', str(library)]
    result = case.operation('compile-crash-release', argv, case.work, fixture.environment, timeout_seconds=60)
    if result['exit'] != 0 or result['retained'] or source.read_bytes() != helper.encode('ascii'):
        raise ValueError('The FreeBSD crash observer could not be compiled.')
    original = library_record(library, sync=True)
    release = ctypes.CDLL(str(library)).release_crash
    release.argtypes = [ctypes.c_char_p] * 4 + [ctypes.c_int]
    release.restype = ctypes.c_int
    if library_record(library)['sha256'] != original['sha256']:
        raise ValueError('The FreeBSD release observer changed.')
    return release


def release_interrupted_worker(fixture, grant, crash, intent):
    import errno
    import fcntl
    import os
    import socket
    from lurker_lab.common.mount_paths import mount_root_metadata
    from lurker_lab.suites.directories.worker_loss import bound_worker_session, private_session_record
    from lurker_lab.suites.storage.storage_inventory import case_sessions, directory_runtime

    uid = os.getuid()
    binding, mount = crash['binding'], grant['mount']
    vault, point = fixture.vault, fixture.point
    root = directory_runtime()
    folder = root / binding['name']
    if (not uid or fixture.identity.system != 'FreeBSD' or fixture.backend != 'cryptomator'
            or grant['interruption'] != dict(binding=binding, released=False)
            or grant['processes'] != [binding[key]['pid'] for key in ('worker', 'monitor')]):
        raise ValueError('The interrupted FreeBSD session changed.')
    probe = crash_probe(fixture, crash['helper'])
    names = ('control.sock', 'backend-process.json', 'backend-result.json', 'backend-ready.json', 'session.json')

    def snapshot(fd):
        if (mount_root_metadata(vault.lstat()) != grant['cipher']
                or bound_worker_session(root, uid, vault, point, 'cryptomator', grant['cipher']) != binding
                or any(fixture.probe.process(pid) != {'absent': True} for pid in grant['processes'])
                or set(os.listdir(fd)) != set(names) or not os.path.samestat(folder.lstat(), os.fstat(fd))):
            raise ValueError('The original worker, monitor or private journal is unresolved.')
        entries = {name: os.stat(name, dir_fd=fd, follow_symlinks=False) for name in names}
        if any(item.st_uid != uid or item.st_nlink != 1 or item.st_mode != (0o140600 if name == 'control.sock' else 0o100600)
               for name, item in entries.items()):
            raise ValueError('Unsafe FreeBSD worker journal.')
        session, = case_sessions(vault, point)
        result = private_session_record(folder / 'backend-result.json', uid)
        if (session['schema'] != 2 or session['managed']['protocol'] != 1 or session.get('fence') is not None
                or not fixture.native_session_matches(session, mount, 'freebsd')
                or session['managed_underlay'] != {k: grant['underlay'][k] for k in ('device', 'inode')}
                or not isinstance(session['boot_id'], list) or len(session['boot_id']) != 16
                or any(type(value) is not int or value not in range(256) for value in session['boot_id'])
                or result['code'] is not None or result['signal'] != 9
                or result['closed_ack'] is not False or private_session_record(folder / 'backend-ready.json', uid) is not True):
            raise ValueError('The private records do not confirm death of this mounted worker.')
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(1)
            if client.connect_ex(str(folder / 'control.sock')) != errno.ECONNREFUSED:
                raise ValueError('The original managed endpoint may still be live.')
        return bytes(session['boot_id']), {name: (entry.st_dev, entry.st_ino, entry.st_ctime_ns)
                                          for name, entry in entries.items()}

    lock = os.open(root / 'lock', os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(lock)
        if info.st_uid != uid or info.st_nlink != 1 or info.st_mode != 0o100600:
            raise ValueError('Unsafe FreeBSD folder lock.')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            boot, entries = snapshot(fd)
            args = (os.fsencode(mount['source']), os.fsencode(point), bytes.fromhex(mount['mount_id'][5:]), boot)
            intent.mkdir(mode=0o700)
            if probe(*args, 1) or probe(*args, 0):
                raise ValueError('The cached FreeBSD mount is busy, replaced or unresolved.')
            if (mount_root_metadata(point.lstat()) != grant['underlay'] or any(point.iterdir())
                    or snapshot(fd) != (boot, entries) or probe(*args, 0)):
                raise ValueError('The original FreeBSD mount directory did not return unchanged.')
            for name, item in entries.items():
                current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino, current.st_ctime_ns) != item:
                    raise ValueError('The interrupted worker journal changed.')
                os.unlink(name, dir_fd=fd)
            if not os.path.samestat(folder.lstat(), os.fstat(fd)):
                raise ValueError('The original worker journal was replaced.')
            folder.rmdir()
        finally:
            os.close(fd)
    finally:
        os.close(lock)
    fixture.case.add_evidence('crash-release', dict(signal=9, closed_ack=False, mounted=False, processes=0))
