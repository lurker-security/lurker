"""Worker-side ownership of one prepared E11 root and its original supervisor."""

import hashlib
from pathlib import Path

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from .isolation_program import administrator_source
from .isolation_root import ROOT_BASE


class FileIsolationTransaction:
    def __init__(self, case, inputs, identity, state, lock, python):
        self.case, self.inputs, self.identity = case, inputs, identity
        self.lock, self.python = dict(lock), python
        self.transaction = hashlib.sha256((case.plan_sha256+'/'+case.recipe['key']).encode()).hexdigest()[:32]
        self.resource = {'kind': 'file-isolation-root', 'transaction': self.transaction, 'lock': self.lock,
                         'path': ROOT_BASE+'/'+self.transaction, 'reason': 'ownership'}
        self.state = state.setdefault('file_isolations', {}).setdefault(self.transaction,
            {'transaction': self.transaction, 'lock': self.lock, 'path': self.resource['path'], 'phase': 'planned'})
        if self.state['lock'] != self.lock or self.state['phase'] != 'planned':
            raise ValueError('file isolation already has an original operation; observe it')
        self.attempted = self.case_started = False
        self.cleanup_result = None

    def _invoke(self, action, *, cleanup=False, specification=None):
        lifecycle = {'prepare', 'inspect', 'retire-unstarted', 'retire-unprepared', 'retire-device-preparation'}
        file_case = {'file-case', 'inspect-file-case', 'retire-file-case'}
        if action not in lifecycle | file_case or (specification is not None) != (action == 'prepare'):
            raise ValueError('invalid worker file-isolation action or specification')
        request = {'schema': 1, 'action': action, 'transaction': self.transaction, 'lock': self.lock}
        if specification is not None:
            request['specification'] = specification
        program = administrator_source(self.identity.system, 'lifecycle' if action in lifecycle else 'file-case')
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        label = 'isolation-'+action
        result = operation(label, [self.identity.sudo, '-n', self.python, '-I', '-S', '-B', '-c', program],
                           self.inputs.source, self.inputs.environment, timeout_seconds=600,
                           control_input=json_bytes(request))
        try:
            observed = load_json(Path(result['log']).read_bytes())
            if not isinstance(observed, dict):
                raise ValueError('isolated administrator response is not an object')
        except (OSError, UnicodeError, ValueError) as error:
            observed = {'state': 'invalid-response', 'error_type': type(error).__name__}
        self.case.add_evidence(('cleanup-' if cleanup else '')+label+'-result', observed)
        valid = (type(observed.get('schema')) is int and observed['schema'] == 1
                 and observed.get('transaction') == self.transaction and observed.get('lock') == self.lock
                 and result['status'] == 'completed' and result['exit'] == 0 and not result['retained'])
        return result, observed, valid

    def prepare(self, specification):
        if self.attempted or self.state['phase'] != 'planned':
            raise ValueError('file-isolation preparation cannot be repeated by its worker')
        self.attempted = True
        self.state['phase'] = 'preparation-attempted'
        result, observed, valid = self._invoke('prepare', specification=specification)
        if valid and observed.get('state') == 'prepared-unstarted':
            self.state['phase'] = 'prepared'
        return result, observed, valid

    def execute(self):
        if self.state['phase'] != 'prepared' or self.case_started:
            raise ValueError('file-isolation execution requires its original prepared transaction')
        self.case_started = True
        self.state['phase'] = 'execution-attempted'
        result, observed, valid = self._invoke('file-case')
        if valid and observed.get('state') == 'file-case-terminal':
            self.state['phase'] = 'commands-terminal'
        return result, observed, valid

    def _retain(self):
        if not any(resource.get('kind') == self.resource['kind'] and resource.get('transaction') == self.transaction
                   for resource in self.case.retained):
            self.case.retained.append(dict(self.resource))
        self.state['phase'] = 'retained'

    def cleanup(self):
        if self.cleanup_result is not None:
            return self.cleanup_result
        try:
            return self._cleanup()
        except Exception as error:
            self._retain()
            self.case.cleanup = 'unknown'
            self.cleanup_result = {'schema': 1, 'transaction': self.transaction, 'clean': False,
                                   'state': 'cleanup-observation-failed', 'error_type': type(error).__name__,
                                   'root': self.resource['path']}
            self.case.add_evidence('isolation-cleanup', self.cleanup_result)
            return self.cleanup_result

    def _cleanup(self):
        clean, observed = not self.attempted, {'state': 'not-started'}
        if self.attempted and not self.case.retained:
            action = 'inspect-file-case' if self.case_started else 'inspect'
            _, observed, valid = self._invoke(action, cleanup=True)
            if valid and observed.get('state') == 'file-case-not-started':
                _, observed, valid = self._invoke('inspect', cleanup=True)
            if valid and not self.case.retained:
                current = observed.get('state')
                if current == 'absent':
                    clean = True
                elif current in {'retired-unstarted', 'retired-unprepared', 'retired-file-case'}:
                    clean = observed.get('root_absent') is True
                else:
                    retire = {'prepared-unstarted': 'retire-unstarted', 'file-case-terminal': 'retire-file-case',
                              'file-case-uncertain': 'retire-file-case'}.get(current)
                    if current == 'preparation-uncertain':
                        retire = 'retire-device-preparation' if observed.get('device_mounted') is True else 'retire-unprepared'
                    if retire:
                        _, observed, valid = self._invoke(retire, cleanup=True)
                        clean = valid and observed.get('root_absent') is True and observed.get('state') == {
                            'retire-unstarted': 'retired-unstarted', 'retire-unprepared': 'retired-unprepared',
                            'retire-device-preparation': 'retired-unprepared', 'retire-file-case': 'retired-file-case'}[retire]
        clean = clean and not self.case.retained
        if not clean:
            self._retain()
        else:
            self.state['phase'] = 'retired' if self.attempted else 'not-started'
        self.case.cleanup = 'clean' if clean else 'unknown'
        self.cleanup_result = {'schema': 1, 'transaction': self.transaction, 'clean': clean,
                               'state': observed.get('state'), 'root': self.resource['path']}
        self.case.add_evidence('isolation-cleanup', self.cleanup_result)
        return self.cleanup_result
