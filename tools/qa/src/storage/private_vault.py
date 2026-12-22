"""Share private file grants between login-user and native BSD vaults."""

from ..interfaces.private_cleanup import cleanup_private_trees, grant_directories


class PrivateVault:
    dispatch = None
    volume = session = None
    private_trees = ('payload', 'home', 'tmp')

    def prepare_payload(self):
        if not self.dispatch:
            grant_directories(self.case, 'payload')

    def observation(self, action, *args):
        reply = self.dispatch('vault', action, *args)
        self.case.retained = reply['retained']
        if 'error' in reply:
            raise ValueError(reply['error'])
        self.session = reply['session']
        return reply['value']

    def bind_source(self):
        self.original = self.observation('bind') if self.dispatch else self.source_record()

    def observe(self, label, *, cleanup=False, alias=None):
        if self.dispatch:
            if alias is not None and alias != self.source.with_name('duplicate-source'):
                raise ValueError('Unexpected vault alias')
            return self.observation('mount', label, cleanup, alias is not None)
        return self.read_mount(label, cleanup=cleanup, alias=alias)

    def released(self, label, *, cleanup=False):
        if self.dispatch:
            return self.observation('released', label, cleanup)
        return self.read_release(label, cleanup=cleanup)

    def release_files(self, names=private_trees):
        resources = vars(self.case).get('resources')
        if not resources:
            return cleanup_private_trees(self.case, names)
        if self.original is not None and self.source_record() != self.original:
            return {'clean': False, 'problem': 'vault-file-changed'}
        return resources.release_trees(names)

    def actions(self, case):
        self.case = case
        if hasattr(type(case), 'request'):
            self.dispatch = case.request
        try:
            self.exercise()
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence(self.evidence_label + '-error', {'error_type': type(error).__name__})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], None)

    def run_actions(self):
        case = self.case
        case.cleanup = 'unknown'
        try:
            if 'resources' in vars(case):
                case.resources.run_vault(self)
            else:
                self.actions(case)
        finally:
            clean = self.record_cleanup()
        case.check('cleanup-complete', clean)

    def record_cleanup(self):
        case = self.case
        try:
            result = self.cleanup()
        except (OSError, ValueError, TypeError, KeyError) as error:
            result = {'clean': False, 'error_type': type(error).__name__}
        case.add_evidence(self.evidence_label + '-cleanup', result)
        case.cleanup = 'clean' if result['clean'] else 'retained'
        if not result['clean'] and not case.retained:
            case.retained.append({'kind': self.resource_kind, 'operation': str(self.source), 'reason': 'protocol'})
        return result['clean']
