"""Run R03 on an installed BSD folder engine and its own native session."""

import os
import signal

from .bsd_process_exit import bsd_process_matches, observe_bsd_sigkill
from .bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.directories.directory_lifecycle import PHASES
from lurker_lab.suites.directories.directory_payload import directory_payload_actions
from lurker_lab.suites.directories.directory_payload_case import execute_directory_payload
from lurker_lab.suites.storage.payload_spec import storage_sources
# Saved Mac release programs also import these session checks from this module.
from ..directories.worker_loss import DirectoryWorkerLoss, bound_worker_session, private_session_record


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
            checks.extend(assertion(name) for name in ('fault-target-exited', 'fault-close-reported', 'fault-session-removed'))
        else:
            checks.extend((assertion(phase + '-close-exit', 0), assertion(phase + '-detached', {'mounted': False, 'sessions': 0})))
    checks.extend(assertion(name) for name in (f'plain-{filesystem}-retired', 'native-inventory-restored', 'cleanup-complete'))
    return preferences | {'id': 'R03', 'key': preferences['key'].replace('/R02/', '/R03/'),
                          'parameters': preferences['parameters'] | {'inputs': storage_sources()}, 'assertions': checks}


class BSDWorkerLoss(DirectoryWorkerLoss):
    def exercise(self, secret):
        case = self.case
        self.create_vault(secret)
        for phase in PHASES:
            self.reopen = phase != 'write'
            self.terminal(phase, 'mount', [self.vault, self.point], secret)
            try:
                mount = self.observe_mount()
                identified = self.backing_action('observe', phase + '-backing') == self.backing
                self.record_mount(phase + '-mount', mount)
            except (OSError, ValueError, KeyError, TypeError) as error:
                case.add_evidence(phase + '-mount-error', {'problem': str(error)})
                identified = False
            case.check(phase + '-mount-identified', identified)
            execute_directory_payload(self, phase, mount)
            case.check(phase + '-volume-before-close', self.observe_mount() == mount
                       and self.backing_action('observe', phase + '-backing-before-close') == self.backing)
            if phase == 'write':
                self.exercise_worker_loss()
            else:
                case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
                case.check(phase + '-detached', self.directory_state())

    def interrupt_worker(self, binding, mount):
        worker, monitor = binding['worker'], binding['monitor']
        expected = self.identity.uid

        def still_owned():
            return (self.observe_mount() == mount and self.session_binding() == binding
                    and bsd_process_matches(monitor, self.probe.process(monitor['pid']), expected)
                    and bsd_process_matches(worker, observed := self.probe.process(worker['pid']), expected)
                    and observed['ppid'] == monitor['pid'])

        return observe_bsd_sigkill(worker['pid'], still_owned)

    def runtime_released(self, binding):
        root = self.session_root()
        return (not os.path.lexists(root / binding['name'])
                and not os.path.lexists(root / ('failed-' + binding['name']))
                and all(self.probe.process(binding[role]['pid']) == {'absent': True}
                        for role in ('worker', 'monitor')))

    def exercise_worker_loss(self):
        case = self.case
        binding, sent = self.request_worker_exit()
        case.check('fault-target-exited', sent == signal.SIGKILL)
        self.fault_close_attempted = True
        result = self.bound_close()
        completed = result['status'] == 'completed' and result['exit'] == 1 and not case.retained
        case.check('fault-close-reported', completed, exit_value=result['exit'], log=result['published_log'],
                   failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')
        try:
            output = bounded_regular_file(result['log'], 65536)
            released = self.runtime_released(binding) and self.directory_state() == {'mounted': False, 'sessions': 0}
            confirmed = (b'Backend exit result is unavailable' in output
                         or b'Backend did not confirm a clean close' in output
                         and f'signal Some({int(signal.SIGKILL)})'.encode() in output)
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('fault-release-error', {'problem': str(error)})
            confirmed, released = False, False
        case.check('fault-session-removed', confirmed and released)
