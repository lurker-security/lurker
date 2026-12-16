"""Read-only absence of an already-admitted original administrator lease helper."""

import inspect

from .linux_guard import guard_owner
from .linux_lease_identity import lease_primitives_source
from .linux_process_identity import linux_original_process_absence,linux_process_identity


def observe_lease_helper_absence(request, *, allow_confirmed_reboot=False):
    import os
    if (not isinstance(request,dict) or set(request)!={'schema','lock','guardian','helper'}
            or type(request['schema']) is not int or request['schema']!=1):
        raise ValueError('lease absence requires its fixed original-process request')
    owner=guard_owner(request['lock'], allow_confirmed_reboot=allow_confirmed_reboot)
    guardian=request['guardian'];helper=request['helper']
    fields={'schema','system','birth_authority','boot','pid','state','ppid','process_group','session',
            'start_ticks','uids','gids','namespaces'}
    if (not isinstance(guardian,dict) or not isinstance(helper,dict) or set(guardian)!=fields or set(helper)!=fields
            or any(type(value['schema']) is not int or value['schema']!=1 or value['system']!='Linux'
                   or value['birth_authority']!='proc-start-ticks' or value['boot']!=owner['boot']
                   or value['state'] in {'Z','X','x'} for value in (guardian,helper))
            or guardian['uids']!=[owner['uid']]*4 or helper['uids']!=[0]*4 or guardian['pid']==helper['pid']
            or any(type(value[name]) is not int or value[name]<(0 if name=='ppid' else 1)
                   for value in (guardian,helper) for name in ('pid','ppid','process_group','session','start_ticks'))):
        raise ValueError('lease absence differs from the original login guardian and root helper')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    current=linux_process_identity(guardian['pid']);observer=linux_process_identity(os.getpid())
    if (stable(current)!=stable(guardian) or current['state'] in {'Z','X','x'}
            or helper['namespaces']!=guardian['namespaces'] or guardian['namespaces']!=observer['namespaces']
            or observer['boot']!=owner['boot']):
        raise ValueError('lease absence changed its original guardian, boot or namespace')
    absence=linux_original_process_absence(helper)
    if stable(linux_process_identity(guardian['pid']))!=stable(guardian):
        raise ValueError('original guardian changed during helper absence observation')
    guard_owner(owner, allow_confirmed_reboot=allow_confirmed_reboot)
    return {'schema':1,'system':'Linux','boot':owner['boot'],'helper':absence}


def administrator_lease_absence_source(*, allow_confirmed_reboot=False):
    source=lease_primitives_source(allow_confirmed_reboot=allow_confirmed_reboot)+'\n'+inspect.getsource(observe_lease_helper_absence)
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('lease absence request exceeds its bound')
 print(json.dumps(observe_lease_helper_absence(load_json(raw),allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native lease absence refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native lease absence source exceeds its bound')
    return source
