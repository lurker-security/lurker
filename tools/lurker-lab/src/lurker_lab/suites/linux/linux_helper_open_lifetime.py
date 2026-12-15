"""Observe one installed helper open without changing its storage or processes."""

import inspect

from lurker_lab.suites.bundles import load_json
from .linux_guard import guard_owner, root_path
from .linux_helper_lifetime import HelperObserverHandles
from .linux_helper_source import administrator_helper_source_lease_source, find_helper_source_lease, observe_helper_source_lease
from .linux_loop_identity import storage_source_record
from .linux_observer_handles import linux_root_observer_witness
from .linux_process_identity import linux_original_process_absence
from .linux_storage_fixture import STORAGE_FIXTURE_BASE
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory


def helper_open_fixture(image,source,phase,owner):
    import os
    from pathlib import Path
    import re
    if (not isinstance(image,str) or type(phase) is not int or not 0<=phase<3
            or not isinstance(source,dict) or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
            or any(type(value) is not int or value<0 for value in source.values())
            or not source['device'] or not source['inode'] or source['mode']!=0o100600
            or source['uid']!=owner['uid'] or source['uid']<=0 or source['links']!=1 or source['bytes']!=536870912):
        raise ValueError('helper open requires its original private source and ordered phase')
    match=re.fullmatch(re.escape(STORAGE_FIXTURE_BASE)+r'/([a-f0-9]{32})/source/image',image)
    if match is None:raise ValueError('helper open image is outside its protected fixture namespace')
    prefix=root_path(Path(STORAGE_FIXTURE_BASE)/match[1],True)
    claim=load_json(root_path(prefix/'journal/claim.json').read_bytes())
    state=load_json(root_path(prefix/'journal/state.json').read_bytes())
    if (not isinstance(claim,dict) or type(claim.get('schema')) is not int or claim['schema']!=1
            or claim.get('scope')!='installed-storage-fixture' or claim.get('lock')!=owner
            or claim.get('transaction')!=match[1] or claim.get('image')!=image or claim.get('source')!=source
            or claim.get('source_parent')!=str(prefix/'source') or claim.get('mountpoint')!=str(prefix/'mnt')
            or claim.get('gid')!=source['gid'] or not isinstance(claim.get('profile'),dict) or not claim['profile']
            or not isinstance(state,dict) or type(state.get('schema')) is not int or state['schema']!=1
            or state.get('status')!='closed' or type(state.get('next_phase')) is not int
            or state['next_phase']!=phase or state.get('current_chain') is not None):
        raise ValueError('helper open fixture changed its original closed source or phase')
    parent=open_mount_directory(str(prefix/'source'));descriptor=None
    try:
        if mount_root_metadata(os.fstat(parent))!=claim.get('source_parent_identity'):
            raise ValueError('helper open source parent changed its original identity')
        descriptor=os.open('image',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        if (storage_source_record(os.fstat(descriptor))!=source
                or storage_source_record(os.stat('image',dir_fd=parent,follow_symlinks=False))!=source):
            raise ValueError('helper open image changed its original source identity')
    finally:
        if descriptor is not None:os.close(descriptor)
        os.close(parent)
    return claim


class HelperOpenLifetime(HelperObserverHandles):
    def __init__(self,request):
        fields={'schema','lock','image','guardian','launcher','helper_sha256','source','phase'}
        if not isinstance(request,dict) or set(request)!=fields:
            raise ValueError('helper open lifetime differs from its fixed request')
        super().__init__({name:value for name,value in request.items() if name not in {'source','phase'}})
        import json
        self.source=json.loads(json.dumps(request['source'],allow_nan=False));self.open_phase=request['phase']
        helper_open_fixture(self.request['image'],self.source,self.open_phase,self.owner)
        self.workflow=None;self.proof=None;self.retirement=None;self.retirement_attempted=False

    def _query(self,required=False):
        request={'schema':1,'lock':self.owner,'image':self.request['image'],'expected_image':self.source,
                 'launcher':self.request['launcher'],'client':self.workflow,'helper_sha256':self.request['helper_sha256'],
                 'watcher':None}
        return observe_helper_source_lease(request) if required else find_helper_source_lease(request)

    @classmethod
    def lease_binding(cls,value):
        import json
        bound=json.loads(json.dumps(value,allow_nan=False));lease=bound['lease']
        for name in ('client','helper','launcher'):lease[name]=cls.stable(lease[name])
        lease['ancestry']=[cls.stable(original) for original in lease['ancestry']]
        return bound

    def advance(self):
        if self.retirement_attempted:raise ValueError('helper open cannot resume after retirement')
        if self.proof is not None:return True
        self._original_live(self.request['launcher']);guard_owner(self.owner)
        helper_open_fixture(self.request['image'],self.source,self.open_phase,self.owner)
        value=self._query()
        if value is None:return False
        if value['source']!=self.source or value['lease']['source']!=self.source or value['lease']['watcher'] is not None:
            raise ValueError('helper open candidate changed its original source or observer route')
        self.workflow=value['lease']['client'];self._capture('workflow',self.workflow)
        self._capture('lease',value['lease']['helper'])
        repeated=self._query(required=True)
        if self.lease_binding(repeated)!=self.lease_binding(value):
            raise ValueError('helper open source lease changed after original process handle capture')
        for record in self.handles.values():
            record['witness']=linux_root_observer_witness(record['fd'],record['original'],0)
        helper_open_fixture(self.request['image'],self.source,self.open_phase,self.owner);guard_owner(self.owner)
        self.proof=repeated
        return True

    def finish(self):
        if self.retirement_attempted:raise ValueError('helper open retirement cannot be repeated')
        self.retirement_attempted=True
        if (self.proof is None or set(self.handles)!={'workflow','lease'}
                or any(record['witness'] is None for record in self.handles.values())
                or any(not self._terminal(role) for role in self.handles)):
            raise ValueError('helper open retirement requires witnessed original terminal roles')
        guard_owner(self.owner);self._original_live(self.request['guardian'])
        caller=linux_original_process_absence(self.request['launcher'])
        if not caller['original_absent']:raise ValueError('original helper open caller has not been reaped')
        absence={role:linux_original_process_absence(record['original']) for role,record in self.handles.items()}
        self.retirement={'schema':1,'system':'Linux','scope':'helper-open-original-roles-retired','boot':self.owner['boot'],
            'observer':self.observer,'caller':caller,'processes':absence,'source':self.source,'phase':self.open_phase,
            'proof':self.proof,'witnesses':{role:record['witness'] for role,record in self.handles.items()},
            'source_lease_proven':True,'mounted_source_proven':False}
        if any(not value['original_absent'] for value in absence.values()):
            raise ValueError('an original helper open role remains present, including a zombie')
        self._close_terminal()
        return self.retirement


def helper_open_lifetime_primitives_source():
    source=administrator_helper_source_lease_source().rsplit('\ntry:\n raw=',1)[0]+'\n'
    source+='STORAGE_FIXTURE_BASE='+repr(STORAGE_FIXTURE_BASE)+'\n'
    source+='\n'.join(inspect.getsource(value) for value in
        (mount_root_metadata,linux_root_observer_witness,HelperObserverHandles,helper_open_fixture,HelperOpenLifetime))
    if len(source.encode())>=128*1024:raise ValueError('helper open lifetime primitives exceed their byte bound')
    return source
