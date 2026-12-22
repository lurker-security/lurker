"""Bind a directory interruption and its ordinary close to one executor grant."""

import os
import re
import stat

from lurker_lab.common.records import bounded_regular_file, load_json
from ..storage.storage_inventory import directory_runtime


def private_session_directory(path, uid):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError('Worker loss requires the private directory session')
    return {'device': info.st_dev, 'inode': info.st_ino}


def private_session_record(path, uid):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077 or info.st_nlink != 1:
        raise ValueError('Worker loss found an unsafe session record')
    return load_json(bounded_regular_file(path, 65536))


def bound_worker_session(root, uid, vault, point, backend, cipher):
    private_session_directory(root, uid)
    directories = sorted(root.glob('session-*'))
    matches = []
    for directory in directories:
        name = directory.name
        if re.fullmatch(r'session-[1-9][0-9]{0,9}-[0-9]{1,39}', name) is None:
            continue
        journal = private_session_directory(directory, uid)
        session = private_session_record(directory / 'session.json', uid)
        if session.get('source') != str(vault) and session.get('mountpoint') != str(point):
            continue
        fields = {'source': str(vault), 'mountpoint': str(point), 'backend': backend, 'readonly': False,
                  'source_identity': {key: cipher[key] for key in ('device', 'inode')}}
        if (any(session.get(key) != expected for key, expected in fields.items())
                or any(not isinstance(session.get(role), dict) or type(session[role].get('pid')) is not int
                       or session[role]['pid'] <= 1 for role in ('process', 'supervisor'))
                or session['process']['pid'] == session['supervisor']['pid']
                or private_session_record(directory / 'backend-process.json', uid) != session['process']):
            raise ValueError('Worker loss could not bind the exact backend session')
        matches.append(fields | {'name': name, 'journal': journal, 'worker': session['process'], 'monitor': session['supervisor']})
    if len(matches) != 1:
        raise ValueError('Worker loss requires one original session')
    return matches[0]


class DirectoryWorkerLoss:
    """Use the session of the granted directory mount."""

    interrupted_mount = None
    fault_close_attempted = False

    def session_root(self):
        return directory_runtime()

    def session_binding(self, *, cleanup=False):
        return bound_worker_session(self.session_root(), self.identity.uid, self.vault, self.point,
                                    self.backend, self.cipher)

    def bound_close(self, *, cleanup=False):
        command = self.case.cleanup_operation if cleanup else self.case.operation
        return command('fault-close-cli', self.cli_argv('unmount', [self.vault]),
                       self.case.work, self.environment, timeout_seconds=150)

    def request_worker_exit(self):
        case = self.case
        if not self.dispatch:
            raise ValueError('Worker interruption requires the host executor')
        reply = self.dispatch('directory-interrupt')
        case.retained, case.cleanup = reply['retained'], reply['cleanup']
        return reply['binding'], reply['signal']

    def cleanup(self, before):
        if self.interrupted_mount is not None:
            if self.case.retained:
                return False, False
            try:
                if (not self.fault_close_attempted and not (self.case.work / 'fault-close-cli/intent.json').exists()
                        and (self.mounted() or self.session_remains())):
                    saved = self.case.resources.record['directory']['interruption']['binding']
                    if self.session_binding(cleanup=True) != saved:
                        raise ValueError('The original worker session changed before cleanup')
                    self.bound_close(cleanup=True)
                if self.case.retained or self.mounted() or self.session_remains():
                    return False, False
            except (OSError, ValueError, KeyError, TypeError) as error:
                self.case.add_evidence('fault-cleanup-error', {'problem': str(error)})
                return False, False
        return super().cleanup(before)
