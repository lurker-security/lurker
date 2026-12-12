"""Read-only absence of the original caller formatter and root initializer."""

import inspect

from .linux_guard import guard_owner
from .linux_cryptsetup_policy import cryptsetup_policy_primitives_source
from .linux_process_identity import linux_original_process_absence,linux_process_identity


def observe_create_process_absence(request, *, allow_confirmed_reboot=False):
    import os
    if (not isinstance(request,dict) or set(request)!={'schema','lock','guardian','processes'}
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['guardian'],dict) or not isinstance(request['processes'],dict)
            or set(request['processes'])!={'format','initialize'}):
        raise ValueError('create retirement requires its two original process roles')
    owner=guard_owner(request['lock'], allow_confirmed_reboot=allow_confirmed_reboot)
    guardian=request['guardian'];processes=request['processes']
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    current=linux_process_identity(guardian['pid']);observer=linux_process_identity(os.getpid())
    if (stable(current)!=stable(guardian) or current['state'] in {'Z','X','x'} or current['uids']!=[owner['uid']]*4
            or current['boot']!=owner['boot'] or current['namespaces']!=observer['namespaces']):
        raise ValueError('create retirement has a different original guardian, boot or namespace')
    for role,uid in (('format',owner['uid']),('initialize',0)):
        original=processes[role]
        if (not isinstance(original,dict) or original.get('uids')!=[uid]*4 or original.get('boot')!=owner['boot']
                or original.get('namespaces')!=current['namespaces']):
            raise ValueError('create retirement changed an original process credential role')
    absence={role:linux_original_process_absence(original) for role,original in processes.items()}
    if stable(linux_process_identity(guardian['pid']))!=stable(guardian):
        raise ValueError('original guardian changed during create retirement')
    guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
    return {'schema':1,'system':'Linux','boot':owner['boot'],'processes':absence}


def administrator_create_absence_source(*, allow_confirmed_reboot=False):
    source=cryptsetup_policy_primitives_source(allow_confirmed_reboot=allow_confirmed_reboot)+'\n'+inspect.getsource(observe_create_process_absence)
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('create retirement request exceeds its bound')
 print(json.dumps(observe_create_process_absence(load_json(raw),allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native create retirement refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('create retirement source exceeds its bound')
    return source
