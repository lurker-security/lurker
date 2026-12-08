"""Admit the original installed helper before private JSON input is written."""

import inspect

from .linux_guard import guard_owner
from .linux_helper_lease import linux_helper_run_role
from .linux_lease_admission import trusted_process_executable
from .linux_lease_identity import lease_primitives_source
from .linux_process_identity import linux_process_identity


def observe_helper_launch(request):
    import os
    import re
    import time
    if (not isinstance(request,dict) or set(request)!={'schema','lock','guardian','child','helper_sha256'}
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['helper_sha256'],str) or re.fullmatch('[a-f0-9]{64}',request['helper_sha256']) is None):
        raise ValueError('native helper input admission differs from its fixed request')
    owner=guard_owner(request['lock']);guardian=request['guardian'];child=request['child']
    if (not isinstance(guardian,dict) or not isinstance(child,dict) or guardian.get('uids')!=[owner['uid']]*4
            or child.get('uids')!=[owner['uid']]*4 or guardian.get('pid')==child.get('pid')
            or child.get('ppid')!=guardian.get('pid') or guardian.get('boot')!=owner['boot'] or child.get('boot')!=owner['boot']):
        raise ValueError('native helper input admission has different original caller roles')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    observer=linux_process_identity(os.getpid())
    def original_processes():
        for original in (guardian,child):
            current=linux_process_identity(original['pid'])
            if (stable(current)!=stable(original) or current['state'] in {'Z','X','x'}
                    or original.get('state') in {'Z','X','x'} or current['boot']!=observer['boot']
                    or current['namespaces']!=observer['namespaces']):
                raise ValueError('native helper input admission changed original birth, credentials or namespace')
    original_processes();path='/usr/lib/lurker/bin/lurker-helper';deadline=time.monotonic()+2
    # The original gate can still be completing exec. No input is authorized
    # by this wait. An unexpected executable or terminal child never passes.
    while os.readlink('/proc/'+str(child['pid'])+'/exe')!=path:
        if time.monotonic()>=deadline:raise ValueError('original child did not execute the fixed installed helper')
        time.sleep(0.005);original_processes()
    executable=trusted_process_executable(child['pid'],path,request['helper_sha256'])
    if not linux_helper_run_role(child['pid'],False):raise ValueError('original child has a different installed helper run role')
    original_processes();guard_owner(owner)
    return {'schema':1,'system':'Linux','scope':'installed-helper-input-admission','boot':owner['boot'],
            'guardian':guardian,'child':child,'executable':executable,'input_policy':'private-memory-pipe'}


def administrator_helper_launch_source():
    source=lease_primitives_source()+'\n'+'\n'.join(inspect.getsource(function) for function in
                              (trusted_process_executable,linux_helper_run_role,observe_helper_launch))
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('native helper input request exceeds its byte bound')
 print(json.dumps(observe_helper_launch(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native helper input admission refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native helper input source exceeds its byte bound')
    return source
