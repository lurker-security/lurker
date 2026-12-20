"""Retain original helper-create roles in a persistent read-only root observer."""

import inspect

from .linux_helper_lifetime import HelperObserverHandles
from .linux_guard import guard_owner
from .linux_helper_create_discovery import administrator_helper_create_discovery_source, discover_helper_create_invocation
from .linux_observer_handles import linux_root_observer_witness
from .linux_process_identity import linux_original_process_absence


class HelperCreateLifetime(HelperObserverHandles):
    def __init__(self,request):
        super().__init__(request)
        self.proofs={};self.workflow=self.source=None
        self.phase='format';self.retirement_attempted=False;self.retirement=None

    def _query(self,phase):
        return discover_helper_create_invocation({'schema':1,'lock':self.owner,'image':self.request['image'],
            'launcher':self.request['launcher'],'workflow':self.workflow,'expected_source':self.source,'phase':phase,
            'helper_sha256':self.request['helper_sha256'],
            'previous_format':self.handles['format']['original'] if phase=='initialize' else None})

    def advance(self):
        if self.retirement_attempted:raise ValueError('helper create lifetime cannot resume after retirement')
        if self.phase=='complete':return True
        self._original_live(self.request['launcher']);guard_owner(self.owner)
        if self.phase=='waiting-format':
            if not self._terminal('format'):return False
            self.phase='initialize'
        value=self._query(self.phase)
        if value is None:return False
        role=self.phase
        if self.workflow is None:
            self.workflow=value['workflow'];self.source=value['source'];self._capture('workflow',self.workflow)
        elif (self.stable(value['workflow'])!=self.stable(self.workflow) or value['source']!=self.source):
            raise ValueError('helper create lifetime changed its original workflow or source')
        self._capture(role,value['crypto'])
        repeated=self._query(role)
        if (repeated is None or self.stable(repeated['crypto'])!=self.stable(self.handles[role]['original'])
                or self.stable(repeated['workflow'])!=self.stable(self.workflow) or repeated['source']!=self.source
                or repeated['policy']!=value['policy'] or repeated['invocation_policy_proven'] is not True
                or repeated['format_completion_proven'] is not False):
            raise ValueError('helper create candidate changed after original process handle capture')
        for name in ('workflow',role):
            record=self.handles[name]
            record['witness']=linux_root_observer_witness(record['fd'],record['original'],0)
        self.proofs[role]=repeated
        self.phase='waiting-format' if role=='format' else 'complete'
        return self.phase=='complete'

    def finish(self):
        if self.retirement_attempted:raise ValueError('helper create retirement cannot be repeated')
        self.retirement_attempted=True
        if (self.phase!='complete' or set(self.handles)!={'workflow','format','initialize'}
                or any(record['witness'] is None for record in self.handles.values())
                or any(not self._terminal(role) for role in self.handles)):
            raise ValueError('helper create retirement requires complete witnessed original terminal roles')
        guard_owner(self.owner);self._original_live(self.request['guardian'])
        caller=linux_original_process_absence(self.request['launcher'])
        if not caller['original_absent']:raise ValueError('original helper caller has not been reaped')
        absence={role:linux_original_process_absence(record['original']) for role,record in self.handles.items()}
        self.retirement={'schema':1,'system':'Linux','scope':'helper-create-original-roles-retired','boot':self.owner['boot'],
            'observer':self.observer,'caller':caller,'processes':absence,'source':self.source,'proofs':self.proofs,
            'witnesses':{role:record['witness'] for role,record in self.handles.items()},
            'invocation_policy_proven':True,'create_success_proven':False}
        if any(not value['original_absent'] for value in absence.values()):
            raise ValueError('an original helper create role remains present, including a zombie')
        self._close_terminal()
        return self.retirement



def helper_create_lifetime_primitives_source():
    source=administrator_helper_create_discovery_source().rsplit('\ntry:\n raw=',1)[0]+'\n'
    source+=inspect.getsource(linux_root_observer_witness)+'\n'+inspect.getsource(HelperObserverHandles)+'\n'+inspect.getsource(HelperCreateLifetime)
    if len(source.encode())>=128*1024:raise ValueError('helper create lifetime primitives exceed their byte bound')
    return source
