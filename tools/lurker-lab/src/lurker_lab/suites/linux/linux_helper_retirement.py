"""Observe both already-admitted S04 root births; process exit alone is insufficient."""

import inspect

from .linux_guard import guard_owner
from .linux_lease_identity import lease_primitives_source
from .linux_lease_retirement import observe_lease_helper_absence


def observe_helper_process_absence(request):
    if (not isinstance(request,dict) or set(request)!={'schema','lock','guardian','processes'}
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['processes'],dict) or set(request['processes'])!={'workflow','lease'}):
        raise ValueError('private-helper retirement requires its two distinct original root roles')
    owner=guard_owner(request['lock']);processes=request['processes']
    if (any(not isinstance(original,dict) or original.get('uids')!=[0]*4 or original.get('boot')!=owner['boot']
            for original in processes.values()) or processes['workflow'].get('pid')==processes['lease'].get('pid')
            or processes['lease'].get('ppid')!=processes['workflow'].get('pid')):
        raise ValueError('private-helper retirement changed its original workflow or direct lease child')
    absence={}
    for role,original in processes.items():
        value=observe_lease_helper_absence({'schema':1,'lock':owner,'guardian':request['guardian'],'helper':original})
        absence[role]=value['helper']
    guard_owner(owner)
    return {'schema':1,'system':'Linux','boot':owner['boot'],'processes':absence}


def administrator_helper_absence_source():
    source=lease_primitives_source()+'\n'+'\n'.join(inspect.getsource(function) for function in
                                                (observe_lease_helper_absence,observe_helper_process_absence))
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('private-helper retirement request exceeds its byte bound')
 print(json.dumps(observe_helper_process_absence(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native private-helper retirement refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('private-helper retirement source exceeds its byte bound')
    return source
