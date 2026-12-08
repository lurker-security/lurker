"""Retain original privileged roles for fixed, read-only helper observers."""

from .linux_guard import guard_owner
from .linux_helper_lease import linux_helper_run_role
from .linux_lease_admission import trusted_process_executable
from .linux_observer_handles import linux_root_observer_witness
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_identity import linux_process_identity


class HelperObserverHandles:
    def __init__(self,request):
        import json
        import os
        import re
        import select
        fields={'schema','lock','image','guardian','launcher','helper_sha256'}
        if (os.getuid()!=0 or os.geteuid()!=0 or not isinstance(request,dict) or set(request)!=fields
                or type(request['schema']) is not int or request['schema']!=1
                or not isinstance(request['helper_sha256'],str) or re.fullmatch('[a-f0-9]{64}',request['helper_sha256']) is None):
            raise ValueError('helper observer lifetime requires its fixed root observer request')
        self.request=json.loads(json.dumps(request,allow_nan=False));self.owner=guard_owner(self.request['lock'])
        self.observer=linux_process_identity(os.getpid());guardian=self.request['guardian'];launcher=self.request['launcher']
        if (not isinstance(guardian,dict) or not isinstance(launcher,dict) or guardian.get('pid')==launcher.get('pid')
                or launcher.get('ppid')!=guardian.get('pid') or self.observer['uids']!=[0]*4
                or any(original.get('uids')!=[self.owner['uid']]*4 or original.get('boot')!=self.owner['boot']
                       or original.get('namespaces')!=self.observer['namespaces'] for original in (guardian,launcher))):
            raise ValueError('helper observer lifetime changed its original guardian or caller roles')
        for original in (guardian,launcher):self._original_live(original)
        linux_original_ancestry(self.observer,guardian,self.owner['uid'])
        path='/usr/lib/lurker/bin/lurker-helper'
        trusted_process_executable(launcher['pid'],path,self.request['helper_sha256'])
        if not linux_helper_run_role(launcher['pid'],False):raise ValueError('helper observer lifetime caller has a different installed role')
        self.poller=select.poll();self.handles={}

    @staticmethod
    def stable(original):
        return {key:value for key,value in original.items() if key!='state'}

    def _original_live(self,original):
        current=linux_process_identity(original['pid'])
        if (self.stable(current)!=self.stable(original) or current['state'] in {'Z','X','x'}
                or original.get('state') in {'Z','X','x'}):
            raise ValueError('helper observer lifetime changed an original live process birth')

    def _capture(self,role,original):
        import json
        import os
        import select
        if role in self.handles or original.get('uids')!=[0]*4 or original.get('boot')!=self.owner['boot']:
            raise ValueError('helper observer lifetime cannot replace an original root role')
        descriptor=os.pidfd_open(original['pid'],0)
        record={'original':json.loads(json.dumps(original,allow_nan=False)),'fd':descriptor,'witness':None}
        self.handles[role]=record  # Keep this original handle even if witness admission fails.
        self.poller.register(descriptor,select.POLLIN)
        witness=linux_root_observer_witness(descriptor,record['original'],0)
        if self.stable(witness['observer'])!=self.stable(self.observer):
            raise ValueError('helper observer process handle belongs to a different root observer')
        record['witness']=witness

    def _terminal(self,role):
        import select
        descriptor=self.handles[role]['fd']
        if descriptor is None:raise ValueError('helper observer original handle is already closed')
        for observed,event in self.poller.poll(0):
            if observed==descriptor:
                if not event&select.POLLIN:raise ValueError('helper observer handle has no definite kernel terminal event')
                return True
        return False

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

