"""Observe installed helper executions from the original desktop ancestry."""

from lurker_lab.suites.interfaces.helper_exec_client import HelperExecClient
from lurker_lab.suites.interfaces.helper_exec_observer import helper_exec_observer_source, same_exec_process
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity, linux_original_process_absence


class DesktopExecActivity:
    PHASES = ('create', 'open-write', 'close-write', 'open-append', 'close-append', 'open-verify', 'close-verify')

    def __init__(self, owner, observer, application, terminal, handles):
        self.owner, self.observer, self.application = owner, observer, application
        self.terminal, self.handles = terminal, handles
        self.phases, self.processes = [], {}

    def advance(self, phase):
        if (len(self.phases) >= len(self.PHASES) or phase != self.PHASES[len(self.phases)]
                or self.phases and self.phases[-1]['executions'] == 0):
            raise ValueError('desktop helper execution phase changed its required order or has no execution')
        self.phases.append({'name': phase, 'executions': 0})

    def record(self, pid):
        import os
        if not self.phases or self.phases[-1]['executions'] >= 16:
            raise ValueError('desktop helper execution is outside a bounded action phase')
        current = linux_process_identity(pid)
        if (current['boot'] != self.owner['boot'] or current['namespaces'] != self.observer['namespaces']
                or current['uids'] not in ([self.owner['uid']] * 4, [0] * 4)
                or current['state'] in {'Z', 'X', 'x'}):
            raise ValueError('desktop helper execution has an unproven native identity')
        ancestor = current
        for _ in range(16):
            if ancestor['pid'] == self.application['pid']:
                if not same_exec_process(ancestor, self.application):
                    raise ValueError('desktop helper execution changed its original application ancestor')
                break
            if ancestor['ppid'] <= 1:
                raise ValueError('desktop helper execution is outside its original application ancestry')
            ancestor = linux_process_identity(ancestor['ppid'])
        else:
            raise ValueError('desktop helper execution exceeds its original application ancestry bound')
        if pid in self.processes:
            record = self.processes[pid]
            if self.terminal(record['fd']) or not same_exec_process(current, record['process']):
                raise ValueError('desktop helper execution replaced its original process identity')
        else:
            if len(self.processes) >= 64:
                raise ValueError('desktop helper execution exceeds its process bound')
            descriptor = os.pidfd_open(pid)
            self.handles.append(descriptor)
            record = {'process': current, 'fd': descriptor, 'executions': 0}
            self.processes[pid] = record
            if self.terminal(descriptor) or not same_exec_process(linux_process_identity(pid), current):
                raise ValueError('desktop helper execution changed during process handle admission')
        record['executions'] += 1
        self.phases[-1]['executions'] += 1

    def finish(self, retired):
        if ([value['name'] for value in self.phases] != list(self.PHASES)
                or any(not 1 <= value['executions'] <= 16 for value in self.phases)
                or not self.processes
                or any(not self.terminal(record['fd']) or not linux_original_process_absence(record['process'])['original_absent']
                       for record in self.processes.values())
                or retired['events'] != 2 + sum(value['executions'] for value in self.phases)
                or sum(record['executions'] for record in self.processes.values()) != retired['events'] - 2):
            raise ValueError('desktop helper execution phases or original process retirement are incomplete')
        return {'schema': 1, 'scope': 'desktop-storage-helper-executions', 'phases': self.phases,
                'processes': [{'process': record['process'], 'executions': record['executions']}
                              for _, record in sorted(self.processes.items())], 'original_processes_absent': True}

    def pending(self):
        pending = []
        for record in self.processes.values():
            original = record['process']
            try:
                absent = self.terminal(record['fd']) and linux_original_process_absence(original)['original_absent']
            except (OSError, ValueError):
                absent = False
            if not absent:
                pending.append({'pid': original['pid'], 'boot': original['boot'], 'original_start_ticks': original['start_ticks']})
        return pending

    def wait(self):
        import time
        while self.pending():
            time.sleep(0.05)


class DesktopAppendExecActivity(DesktopExecActivity):
    PHASES = ('open-append', 'close-append')


class DesktopExecClient(HelperExecClient):
    activity = DesktopExecActivity

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.phases = []

    def _source(self):
        return helper_exec_observer_source(self.helper_path, activity_type=self.activity)

    def phase(self, name):
        if (self.failure or len(self.phases) >= len(self.activity.PHASES)
                or name != self.activity.PHASES[len(self.phases)]):
            self._fail('desktop-helper-phase-invalid')
            raise ValueError('desktop helper execution phase cannot be skipped or repeated')
        self._write({'schema': 1, 'action': 'phase', 'phase': name})
        if self._receive('phase') != {'schema': 1, 'state': 'phase', 'phase': name}:
            self._fail('desktop-helper-phase-unproven')
            raise ValueError('desktop helper execution phase was not acknowledged')
        self.phases.append(name)

    def _completion_fields(self):
        return super()._completion_fields() | {'activity'}

    def _retirement_valid(self, value):
        try:
            activity, retired = value['activity'], value['retirement']
            phases = activity['phases']
            count = sum(phase['executions'] for phase in phases)
            processes = activity['processes']
            return (set(activity) == {'schema', 'scope', 'phases', 'processes', 'original_processes_absent'}
                and type(activity['schema']) is int and activity['schema'] == 1
                and activity['scope'] == 'desktop-storage-helper-executions' and activity['original_processes_absent'] is True
                and [phase['name'] for phase in phases] == self.phases == list(self.activity.PHASES)
                and all(set(phase) == {'name', 'executions'} and type(phase['executions']) is int and 1 <= phase['executions'] <= 16 for phase in phases)
                and isinstance(processes, list) and 1 <= len(processes) <= 64
                and len({record['process']['pid'] for record in processes}) == len(processes)
                and all(set(record) == {'process', 'executions'} and type(record['executions']) is int and 1 <= record['executions'] <= count
                        and record['process']['uids'] in ([self.owner['uid']] * 4, [0] * 4)
                        and record['process']['boot'] == self.owner['boot']
                        and record['process']['namespaces'] == self.guardian['namespaces'] for record in processes)
                and sum(record['executions'] for record in processes) == count
                and retired == {'schema': 1, 'events': count + 2, 'allowed': count + 2,
                                'mark_removed': True, 'queue_empty': True, 'file_unchanged': True})
        except (ValueError, TypeError, KeyError, AttributeError):
            return False


class DesktopAppendExecClient(DesktopExecClient):
    activity = DesktopAppendExecActivity
