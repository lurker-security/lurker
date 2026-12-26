"""Resolve backing-file prompt labels through the installed CLI's native lease."""

import inspect

from .linux_guard import guard_owner
from .linux_process_fds import linux_process_descriptors
from .linux_lease_admission import (administrator_cli_lease_source,linux_helper_lease_role,
                                    observe_cli_loop_lease,trusted_process_executable)
from .linux_process_identity import linux_process_identity


def linux_source_loop_candidates(helper,source):
    """Return supporting descriptor candidates, never lease ownership or absence."""
    import os
    if (os.geteuid()!=0 or not isinstance(helper,dict) or helper.get('system')!='Linux'
            or helper.get('birth_authority')!='proc-start-ticks' or helper.get('uids')!=[0]*4
            or type(helper.get('pid')) is not int or helper['pid']<=0
            or type(helper.get('start_ticks')) is not int or helper['start_ticks']<=0
            or not isinstance(source,dict) or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
            or any(type(value) is not int or value<0 for value in source.values())
            or not source['device'] or not source['inode'] or source['uid']<=0 or source['mode']!=0o100600
            or source['links']!=1 or source['bytes']!=536870912):
        raise ValueError('source-loop candidates require an original root helper and private smoke source')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    def original():
        current=linux_process_identity(helper['pid'])
        if stable(current)!=stable(helper) or current['state'] in {'Z','X','x'} or helper['state'] in {'Z','X','x'}:
            raise ValueError('source-loop candidate owner changed its original live root birth')
    original();descriptors=linux_process_descriptors(helper['pid'])
    readable=any(entry['kind']=='regular' and {key:entry[key] for key in source}==source
                 and not entry['flags']&0x200000 and entry['flags']&os.O_ACCMODE in {os.O_RDONLY,os.O_RDWR}
                 for entry in descriptors)
    units={os.minor(entry['rdevice']) for entry in descriptors if readable and entry['kind']=='block'
           and type(entry['rdevice']) is int and entry['rdevice']>0 and os.major(entry['rdevice'])==7
           and not entry['flags']&0x200000 and entry['flags']&os.O_ACCMODE==os.O_RDWR}
    if len(units)>128 or any(not 0<=unit<=9999999 for unit in units):
        raise ValueError('source-loop candidate count or unit exceeds its native bound')
    original()
    return ['/dev/loop'+str(unit) for unit in sorted(units)]


def observe_cli_source_lease(request):
    import os
    from pathlib import Path
    import re
    if (not isinstance(request,dict)
            or set(request)!={'schema','lock','image','expected_image','client','cli_sha256','helper_sha256','watcher'}
            or type(request['schema']) is not int or request['schema']!=1
            or any(not isinstance(request[name],str) or re.fullmatch('[a-f0-9]{64}',request[name]) is None
                   for name in ('cli_sha256','helper_sha256'))):
        raise ValueError('native CLI source discovery differs from its fixed request')
    owner=guard_owner(request['lock']);client=request['client']
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    if (not isinstance(client,dict) or client.get('uids')!=[owner['uid']]*4 or client.get('boot')!=owner['boot']
            or stable(linux_process_identity(client['pid']))!=stable(client) or client.get('state') in {'Z','X','x'}):
        raise ValueError('native CLI source discovery changed its original login-user birth')
    cli=trusted_process_executable(client['pid'],'/usr/lib/lurker/bin/lurker',request['cli_sha256'])
    entries=[entry for entry in Path('/proc').iterdir() if entry.name.isascii() and entry.name.isdecimal()]
    if len(entries)>100000:raise ValueError('native CLI source discovery exceeds its process bound')
    candidates=[]
    for entry in entries:
        try:
            if os.readlink(entry/'exe')=='/usr/lib/lurker/bin/lurker-helper':candidates.append(int(entry.name))
        except (FileNotFoundError,ProcessLookupError):continue
    if len(candidates)>128:raise ValueError('native CLI source discovery exceeds its installed-role bound')
    matches={};units=set()
    for pid in candidates:
        try:
            helper=linux_process_identity(pid)
            if (helper['uids']!=[0]*4 or helper['state'] in {'Z','X','x'} or helper['boot']!=owner['boot']
                    or helper['namespaces']!=client['namespaces']):continue
            endpoint=linux_helper_lease_role(pid,owner['uid'])
            if endpoint is None:continue
            trusted_process_executable(pid,'/usr/lib/lurker/bin/lurker-helper',request['helper_sha256'])
            for loop in linux_source_loop_candidates(helper,request['expected_image']):
                units.add(loop)
                if len(units)>128:raise ValueError('native CLI source discovery exceeds its loop bound')
                try:value=observe_cli_loop_lease(request|{'loop':loop})
                except ValueError:continue  # A candidate FD alone cannot authorize credential input.
                proof=value['lease']
                if (stable(proof['client'])!=stable(client) or stable(proof['helper'])!=stable(helper)
                        or proof['endpoint']!=endpoint):
                    raise ValueError('native CLI source discovery changed its original helper or control peer')
                matches[(pid,loop)]=value
        except (FileNotFoundError,ProcessLookupError):continue
    if len(matches)!=1:raise ValueError('native CLI source has no unique installed source/loop/peer proof')
    guard_owner(owner)
    if trusted_process_executable(client['pid'],cli['path'],cli['sha256'])!=cli:
        raise ValueError('native CLI executable changed during source discovery')
    return next(iter(matches.values()))


def administrator_cli_source_lease_source():
    source=administrator_cli_lease_source().rsplit('\ntry:\n raw=',1)[0]+'\n'+'\n'.join(inspect.getsource(function) for function in
                                                                                    (linux_source_loop_candidates,observe_cli_source_lease))
    source+='''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('native CLI source request exceeds its byte bound')
 print(json.dumps(observe_cli_source_lease(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native CLI source-lease discovery refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native CLI source observer exceeds its byte bound')
    return source
