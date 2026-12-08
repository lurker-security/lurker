"""Retain original helper-create roles in a persistent read-only root observer."""

import inspect

from .linux_guard import guard_owner
from .linux_helper_create_discovery import administrator_helper_create_discovery_source, discover_helper_create_invocation
from .linux_helper_lease import linux_helper_run_role
from .linux_lease_admission import trusted_process_executable
from .linux_observer_handles import linux_root_observer_witness
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_identity import linux_original_process_absence, linux_process_identity


class HelperCreateLifetime:
    def __init__(self,request):
        import json
        import os
        import re
        import select
        fields={'schema','lock','image','guardian','launcher','helper_sha256'}
        if (os.getuid()!=0 or os.geteuid()!=0 or not isinstance(request,dict) or set(request)!=fields
                or type(request['schema']) is not int or request['schema']!=1
                or not isinstance(request['helper_sha256'],str) or re.fullmatch('[a-f0-9]{64}',request['helper_sha256']) is None):
            raise ValueError('helper create lifetime requires its fixed root observer request')
        self.request=json.loads(json.dumps(request,allow_nan=False));self.owner=guard_owner(self.request['lock'])
        self.observer=linux_process_identity(os.getpid());guardian=self.request['guardian'];launcher=self.request['launcher']
        if (not isinstance(guardian,dict) or not isinstance(launcher,dict) or guardian.get('pid')==launcher.get('pid')
                or launcher.get('ppid')!=guardian.get('pid') or self.observer['uids']!=[0]*4
                or any(original.get('uids')!=[self.owner['uid']]*4 or original.get('boot')!=self.owner['boot']
                       or original.get('namespaces')!=self.observer['namespaces'] for original in (guardian,launcher))):
            raise ValueError('helper create lifetime changed its original guardian or caller roles')
        for original in (guardian,launcher):self._original_live(original)
        linux_original_ancestry(self.observer,guardian,self.owner['uid'])
        path='/usr/lib/lurker/bin/lurker-helper'
        trusted_process_executable(launcher['pid'],path,self.request['helper_sha256'])
        if not linux_helper_run_role(launcher['pid'],False):raise ValueError('helper create lifetime caller has a different installed role')
        self.poller=select.poll();self.handles={};self.proofs={};self.workflow=self.source=None
        self.phase='format';self.retirement_attempted=False;self.retirement=None

    @staticmethod
    def stable(original):
        return {key:value for key,value in original.items() if key!='state'}

    def _original_live(self,original):
        current=linux_process_identity(original['pid'])
        if (self.stable(current)!=self.stable(original) or current['state'] in {'Z','X','x'}
                or original.get('state') in {'Z','X','x'}):
            raise ValueError('helper create lifetime changed an original live process birth')

    def _capture(self,role,original):
        import json
        import os
        import select
        if role in self.handles or original.get('uids')!=[0]*4 or original.get('boot')!=self.owner['boot']:
            raise ValueError('helper create lifetime cannot replace an original root role')
        descriptor=os.pidfd_open(original['pid'],0)
        record={'original':json.loads(json.dumps(original,allow_nan=False)),'fd':descriptor,'witness':None}
        self.handles[role]=record  # Keep this original handle even if witness admission fails.
        self.poller.register(descriptor,select.POLLIN)
        witness=linux_root_observer_witness(descriptor,record['original'],0)
        if self.stable(witness['observer'])!=self.stable(self.observer):
            raise ValueError('helper create process handle belongs to a different root observer')
        record['witness']=witness

    def _terminal(self,role):
        import select
        descriptor=self.handles[role]['fd']
        if descriptor is None:raise ValueError('helper create original handle is already closed')
        for observed,event in self.poller.poll(0):
            if observed==descriptor:
                if not event&select.POLLIN:raise ValueError('helper create handle has no definite kernel terminal event')
                return True
        return False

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

    def pending(self):
        return [{'role':role,'pid':record['original']['pid'],'boot':record['original']['boot'],
                 'original_start_ticks':record['original']['start_ticks'],'fd':record['fd'],
                 'witness_bound':record['witness'] is not None}
                for role,record in self.handles.items() if record['fd'] is not None]

    def _close_terminal(self):
        import os
        for role,record in self.handles.items():
            if record['fd'] is not None and self._terminal(role):
                self.poller.unregister(record['fd']);os.close(record['fd']);record['fd']=None

    def wait(self):
        while self.pending():
            self._close_terminal()
            if self.pending():self.poller.poll(1000)


def helper_create_lifetime_primitives_source():
    source=administrator_helper_create_discovery_source().rsplit('\ntry:\n raw=',1)[0]+'\n'
    source+=inspect.getsource(linux_root_observer_witness)+'\n'+inspect.getsource(HelperCreateLifetime)
    if len(source.encode())>=128*1024:raise ValueError('helper create lifetime primitives exceed their byte bound')
    return source
