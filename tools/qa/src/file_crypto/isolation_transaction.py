"""Worker-side ownership of one prepared E11 root and its original supervisor."""

import hashlib
from pathlib import Path

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from .isolation_program import administrator_source
from .isolation_devfs import PREVIOUS_ROOT_BASE, ROOT_BASE


def isolation_id(plan, key):
    return hashlib.sha256((plan + '/' + key).encode()).hexdigest()[:32]


def retained_preparation(target, case, python, evidence):
    """Bind an aborted device preparation to the one original E11 grant."""
    transaction = isolation_id(target.sha, case['key'])
    command = evidence('E11', 'isolation-prepare-command')
    inspected = evidence('E11', 'cleanup-isolation-inspect-result')
    resource = dict(kind='file-isolation-root', transaction=transaction, lock=target.owner,
                    path=PREVIOUS_ROOT_BASE + '/' + transaction, reason='ownership')
    if (target.identity.system != 'DragonFly' or [grant['key'] for grant in target.grants] != [case['key']]
            or case['cleanup'] != 'unknown' or case['steps'][-1]['id'] != 'isolation-prepared'
            or command['argv'][:3] != [target.identity.sudo, '-n', python]
            or command['status'] != 'completed' or command['exit'] != 1 or command['retained'] is not False
            or inspected['transaction'] != transaction or inspected['lock'] != target.owner
            or inspected['state'] != 'preparation-uncertain' or inspected['device_mounted'] is not False
            or evidence('E11', 'retained-resources')['resources'] != [resource]):
        raise ValueError('The incomplete file isolation grant changed.')
    return dict(schema=1, action='retire-device-preparation', transaction=transaction, lock=target.owner)


def release_preparation(target, python, request):
    from lurker_lab.common.records import atomic_json
    from ..packages.retained_host import run

    proof = run(target, python, administrator_source(target.identity.system, 'lifecycle'), request, admin=True, timeout=600)
    if (proof['transaction'] != request['transaction'] or proof['lock'] != target.owner
            or proof['state'] != 'retired-unprepared' or proof['root_absent'] is not True
            or proof['execution_started'] is not False or proof['references']['processes'] != []):
        raise ValueError('The private device grant is unresolved.')
    atomic_json(target.output / 'isolation-released.json', dict(transaction=request['transaction'], released=True))


class FileIsolationTransaction:
    def __init__(self, case, inputs, identity, state, lock, python):
        self.case, self.inputs, self.identity = case, inputs, identity
        self.lock, self.python = dict(lock), python
        self.transaction = isolation_id(case.plan_sha256, case.recipe['key'])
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
