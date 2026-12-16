"""R01 generated SQLite files on a held native mount, with immutable phase journals."""

import hashlib
import os
from pathlib import Path

from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.suites.bundles import load_json
from .mounted_identity import MountGuard
from .mounted_payload import PayloadFailure, payload_journal_path
from lurker_lab.common.checks.native_probe import native_query
from .payload_files import PAYLOAD_DIRECTORY, PayloadDirectory
from .sqlite_profile import run_sqlite_profile, sqlite_profile_actions


DATABASE = 'profile.sqlite'


def sqlite_mount_actions(phase):
    return ('create-profile-directory' if phase == 'write' else 'open-profile-directory', 'bind-profile-file',
            *('sql-' + name for name in sqlite_profile_actions(phase)), 'profile-file-closed',
            'sync-profile-directory', 'sync-mount-root', 'phase-complete')


def sqlite_file_identity(directory, descriptor):
    directory.check(True)
    directory.guard.check_descriptor(descriptor, True)
    current = os.fstat(descriptor)
    if (current.st_uid != os.getuid() or current.st_gid != os.getgid()
            or current.st_mode != 0o100600 or current.st_nlink != 1 or current.st_size > 4*1024**2):
        raise ValueError('SQLite profile is not a bounded private caller file')
    parent = directory.check(True)
    if parent['uid'] != os.getuid() or parent['gid'] != os.getgid() or parent['mode'] != 0o40700:
        raise ValueError('SQLite profile directory is not private to the invoking user')
    # A normal reopen can change the native device number. Each phase requires
    # its independent native mount/source proof; persistent inode identities remain.
    return {'directory': {key: parent[key] for key in ('inode', 'uid', 'gid', 'mode')},
            'database': {'inode': current.st_ino, 'uid': current.st_uid, 'gid': current.st_gid,
                         'mode': current.st_mode, 'links': current.st_nlink}}


def run_mounted_sqlite(guard, phase, journal, expected_profile=None):
    import sqlite3
    planned = sqlite_mount_actions(phase)
    if (not isinstance(guard, MountGuard) or os.geteuid() == 0 or os.getuid() != os.geteuid()
            or phase == 'write' and expected_profile is not None
            or phase != 'write' and not isinstance(expected_profile, dict)):
        raise ValueError('mounted SQLite requires its original login-user fixture and phase identity')
    journal = payload_journal_path(guard, journal)
    journal.mkdir(mode=0o700)
    mount = guard.check(True)
    claim = {'schema': 1, 'phase': phase, 'uid': os.getuid(), 'gid': os.getgid(), 'pid': os.getpid(),
             'mount': mount, 'actions': list(planned), 'expected_profile': expected_profile}
    atomic_json(journal/'intent.json', claim)
    birth = native_query(journal, 'process-birth', ['/bin/ps', '-p', str(os.getpid()), '-o', 'lstart='], timeout=30, limit=4096)
    signature = Path(birth['stdout']['path']).read_text().strip()
    if birth['exit'] != 0 or Path(birth['stderr']['path']).stat().st_size or not 1 <= len(signature) <= 128:
        raise ValueError('mounted SQLite worker has no native birth identity')
    claim.update(signature=signature, signature_tz='UTC')
    atomic_json(journal/'claim.json', claim)
    result = {'schema': 1, 'phase': phase, 'uid': claim['uid'], 'gid': claim['gid'], 'mount': mount,
              'claim_sha256': hashlib.sha256(json_bytes(claim)).hexdigest(), 'actions': [],
              'status': 'RUNNING', 'first_failure': None, 'profile_identity': None, 'sql': None}
    directory, descriptor, connection, sql_started = None, None, None, False

    def action(name, operation):
        if name != planned[len(result['actions'])]: raise ValueError('mounted SQLite action is out of order')
        entry = {'id': name, 'status': 'RUNNING'}
        result['actions'].append(entry)
        try:
            atomic_json(journal/'state.json', result)
            guard.check(True)
            entry['observation'] = operation()
            guard.check(True)
            entry['status'] = 'PASS'
            atomic_json(journal/'state.json', result)
        except Exception as error:
            entry.update(status='FAIL', error_type=type(error).__name__)
            result.update(status='FAIL', first_failure=name)
            raise

    def open_directory():
        nonlocal directory
        directory = PayloadDirectory(guard, create=phase == 'write')
        return directory.check(True)

    def bind():
        nonlocal descriptor
        if phase == 'write':
            if directory.names(): raise ValueError('new SQLite profile directory is not empty')
            directory.create(DATABASE, b'')
        if directory.names() != {DATABASE}: raise ValueError('closed SQLite profile has unexpected entries')
        descriptor, _ = directory._open_regular(DATABASE, os.O_RDONLY)
        profile = sqlite_file_identity(directory, descriptor)
        if expected_profile is not None and json_bytes(profile) != json_bytes(expected_profile):
            raise ValueError('SQLite profile differs from its original inode identities')
        result['profile_identity'] = profile
        return profile

    def check():
        original = sqlite_file_identity(directory, descriptor)
        if json_bytes(original) != json_bytes(result['profile_identity']):
            raise ValueError('SQLite held profile identity changed')
        names = directory.names()
        if DATABASE not in names or not names <= {DATABASE, DATABASE+'-wal', DATABASE+'-shm'}:
            raise ValueError('SQLite profile has an unexpected native directory entry')
        for name in names:
            opened, _ = directory._open_regular(name, os.O_RDONLY)
            try:
                if name == DATABASE and json_bytes(sqlite_file_identity(directory, opened)) != json_bytes(original):
                    raise ValueError('SQLite named database differs from its held original file')
                info = os.fstat(opened)
                if info.st_uid != os.getuid() or info.st_gid != os.getgid() or info.st_mode != 0o100600:
                    raise ValueError('SQLite sidecar is not a private caller file')
            finally: os.close(opened)
        return original

    try:
        action(planned[0], open_directory)
        action('bind-profile-file', bind)
        check()
        path = Path(guard.path)/PAYLOAD_DIRECTORY/DATABASE
        connection = sqlite3.connect(path.as_uri()+'?mode=rw', uri=True, timeout=1)
        prefix = list(result['actions'])
        def publish(sql):
            result['sql'] = load_json(json_bytes(sql))
            result['actions'] = prefix + [entry | {'id': 'sql-'+entry['id']} for entry in sql['actions']]
            if sql['first_failure'] is not None:
                result.update(status='FAIL', first_failure='sql-'+sql['first_failure'])
            atomic_json(journal/'state.json', result)
        sql_started = True
        sql = run_sqlite_profile(connection, phase, check=check, publish=publish)
        publish(sql)
        if sql['status'] != 'PASS': raise PayloadFailure(result)
        def closed():
            check()
            if sql['connection_closed'] is not True or directory.names() != {DATABASE}:
                raise ValueError('SQLite connection or sidecar remains after normal application close')
            return {'connection_closed': True, 'profile_identity': result['profile_identity']}
        action('profile-file-closed', closed)
        action('sync-profile-directory', lambda: directory.sync() or {'synced': True})
        action('sync-mount-root', lambda: directory.sync(root=True) or {'synced': True})
        action('phase-complete', lambda: {'rows': 1 if phase == 'write' else 2, 'profile_identity': check()})
        result['status'] = 'PASS'
    except Exception as error:
        if result['first_failure'] is None:
            name = planned[len(result['actions'])]
            result['actions'].append({'id': name, 'status': 'FAIL', 'error_type': type(error).__name__})
            result['first_failure'] = name
        result['status'] = 'FAIL'
        atomic_json(journal/'state.json', result)
        atomic_json(journal/'result.json', result)
        raise PayloadFailure(result) from error
    finally:
        if connection is not None and not sql_started: connection.close()
        if descriptor is not None: os.close(descriptor)
        if directory is not None: directory.close()
    atomic_json(journal/'state.json', result)
    atomic_json(journal/'result.json', result)
    return load_json(json_bytes(result))
