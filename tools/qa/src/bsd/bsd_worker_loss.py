"""Run R03 on an installed BSD folder engine and its own native session."""

import os
from pathlib import Path
import re
import signal
import stat

from .bsd_process_exit import bsd_process_matches, observe_bsd_sigkill
from .bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.directories.directory_lifecycle import PHASES
from lurker_lab.suites.directories.directory_payload import directory_payload_actions
from lurker_lab.suites.directories.directory_payload_case import execute_directory_payload
from lurker_lab.suites.storage.payload_spec import storage_sources


def bsd_worker_loss_recipe(preferences):
    filesystem = preferences['key'].split('/')[3]
    checks = [assertion(name) for name in ('installed-artifact-match', 'pinned-inputs-match', 'native-inventory-readable',
                                          f'plain-{filesystem}-backing', 'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified')))
        checks.extend(assertion(phase + '-payload-' + action) for action in directory_payload_actions(phase))
        checks.append(assertion(phase + '-volume-before-close'))
        if phase == 'write':
            checks.extend(assertion(name) for name in ('fault-target-exited', 'fault-close-reported', 'fault-session-archived'))
        else:
            checks.extend((assertion(phase + '-close-exit', 0), assertion(phase + '-detached')))
    checks.extend(assertion(name) for name in (f'plain-{filesystem}-retired', 'native-inventory-restored', 'cleanup-complete'))
    return preferences | {'id': 'R03', 'key': preferences['key'].replace('/R02/', '/R03/'),
                          'parameters': preferences['parameters'] | {'inputs': storage_sources()}, 'assertions': checks}


def private_session_directory(path, uid):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError('BSD worker loss requires the private directory session')
    return {'device': info.st_dev, 'inode': info.st_ino}


def private_session_record(path, uid):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077 or info.st_nlink != 1:
        raise ValueError('BSD worker loss found an unsafe session record')
    return load_json(bounded_regular_file(path, 65536))


def bound_worker_session(root, uid, vault, point, backend, cipher, *, archived=None):
    private_session_directory(root, uid)
    directories = (root / ('failed-' + archived),) if archived else sorted(root.glob('session-*'))
    matches = []
    for directory in directories:
        name = directory.name.removeprefix('failed-') if archived else directory.name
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
            raise ValueError('BSD worker loss could not bind the exact backend session')
        matches.append(fields | {'name': name, 'journal': journal, 'worker': session['process'], 'monitor': session['supervisor']})
    if len(matches) != 1:
        raise ValueError('BSD worker loss requires one original session')
    return matches[0]


class BSDWorkerLoss:
    """Use a platform's existing directory fixture for the CLI regression."""

    interrupted_mount = None
    fault_close_attempted = False

    def session_root(self):
        return Path(f'/var/run/lurker-run/{self.identity.uid}/folders')

    def session_binding(self, *, archived=None):
        return bound_worker_session(self.session_root(), self.identity.uid, self.vault, self.point,
                                    self.backend, self.cipher, archived=archived)

    def bound_close(self, *, cleanup=False):
        command = self.case.cleanup_operation if cleanup else self.case.operation
        return command('fault-close-cli', self.cli_argv('unmount', [self.vault]),
                       self.case.work, self.environment, timeout_seconds=150)

    def exercise(self, secret):
        case = self.case
        self.create_vault(secret)
        for phase in PHASES:
            self.reopen = phase != 'write'
            self.terminal(phase, 'mount', [self.vault, self.point], secret)
            try:
                mount = self.observe_mount()
                identified = self.backing_action('observe', phase + '-backing') == self.backing
                case.add_evidence(phase + '-mount', mount)
            except (OSError, ValueError, KeyError, TypeError) as error:
                case.add_evidence(phase + '-mount-error', {'problem': str(error)})
                identified = False
            case.check(phase + '-mount-identified', identified)
            execute_directory_payload(self, phase, mount)
            case.check(phase + '-volume-before-close', self.observe_mount() == mount
                       and self.backing_action('observe', phase + '-backing-before-close') == self.backing)
            if phase == 'write':
                self.exercise_worker_loss(mount)
            else:
                case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
                case.check(phase + '-detached', not self.probe.mount_present(str(self.point)) and not self.session_remains())

    def interrupt_worker(self, binding, mount):
        worker, monitor = binding['worker'], binding['monitor']
        expected = self.identity.uid

        def still_owned():
            return (self.observe_mount() == mount and self.session_binding() == binding
                    and bsd_process_matches(monitor, self.probe.process(monitor['pid']), expected)
                    and bsd_process_matches(worker, observed := self.probe.process(worker['pid']), expected)
                    and observed['ppid'] == monitor['pid'])

        return observe_bsd_sigkill(worker['pid'], still_owned)

    def archive_terminal_result(self, binding):
        root = self.session_root()
        original = root / binding['name']
        if os.path.lexists(original) or self.session_binding(archived=binding['name']) != binding:
            raise ValueError('BSD failed session is not the original archived directory')
        for role in ('worker', 'monitor'):
            if self.probe.process(binding[role]['pid']) != {'absent': True}:
                raise ValueError(f'BSD failed session still has its {role}')
        path = root / ('failed-' + binding['name']) / 'backend-result.json'
        try:
            record = private_session_record(path, self.identity.uid)
        except FileNotFoundError:
            return None
        return {name: record[name] for name in ('code', 'signal', 'closed_ack')}

    def exercise_worker_loss(self, mount):
        case = self.case
        try:
            binding = self.session_binding()
            self.interrupted_mount = mount
            sent = self.interrupt_worker(binding, mount)
            case.add_evidence('fault-worker', binding | {'signal': sent})
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('fault-worker-error', {'problem': str(error)})
            sent = None
        case.check('fault-target-exited', sent == signal.SIGKILL)
        self.fault_close_attempted = True
        result = self.bound_close()
        completed = result['status'] == 'completed' and result['exit'] == 1 and not case.retained
        case.check('fault-close-reported', completed, exit_value=result['exit'], log=result['published_log'],
                   failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')
        try:
            output = bounded_regular_file(result['log'], 65536)
            terminal = self.archive_terminal_result(binding)
            released = not self.probe.mount_present(str(self.point)) and not self.session_remains()
            case.add_evidence('fault-archive', {'session': binding, 'terminal': terminal, 'released': released})
            if terminal is None:
                confirmed = b'Backend exit result is unavailable' in output
            else:
                confirmed = (terminal == {'code': None, 'signal': signal.SIGKILL, 'closed_ack': False}
                             and b'Backend did not confirm a clean close' in output)
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('fault-archive-error', {'problem': str(error)})
            confirmed, released = False, False
        case.check('fault-session-archived', confirmed and released)
        self.interrupted_mount = None

    def cleanup(self, before):
        if self.interrupted_mount is not None:
            if self.case.retained:
                return False, False
            try:
                if not self.fault_close_attempted:
                    self.bound_close(cleanup=True)
                if self.case.retained or self.probe.mount_present(str(self.point)) or self.session_remains():
                    return False, False
            except (OSError, ValueError, KeyError, TypeError) as error:
                self.case.add_evidence('fault-cleanup-error', {'problem': str(error)})
                return False, False
        return super().cleanup(before)
