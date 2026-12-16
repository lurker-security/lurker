"""Read-only S04 admission for a root workflow and its distinct source-lease helper."""

import inspect

from .linux_guard import guard_owner
from .linux_lease_admission import linux_helper_lease_role,trusted_process_executable
from .linux_lease_identity import lease_primitives_source,linux_lease_source_peer
from .linux_lease_watch import linux_pidfd_witness
from .linux_loop_identity import observe_linux_loop
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_identity import linux_process_identity


def linux_helper_run_role(pid,privileged):
    import os
    if os.geteuid()!=0 or type(pid) is not int or pid<=0 or type(privileged) is not bool:
        raise ValueError('native helper role requires an administrator observer and an explicit run role')
    descriptor=os.open('/proc/'+str(pid)+'/cmdline',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:raw=os.read(descriptor,16385)
    finally:os.close(descriptor)
    if len(raw)>16384:raise ValueError('native helper run command exceeds its byte bound')
    expected=[b'/usr/lib/lurker/bin/lurker-helper']+([b'--as-root'] if privileged else [])+[b'run',b'']
    return raw.split(b'\0')==expected


def observe_helper_loop_lease(request):
    import os
    from pathlib import Path
    import re
    if (not isinstance(request,dict)
            or set(request)!={'schema','lock','image','expected_image','loop','launcher','client','helper_sha256','watcher'}
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['helper_sha256'],str) or re.fullmatch('[a-f0-9]{64}',request['helper_sha256']) is None):
        raise ValueError('native private-helper lease differs from its fixed request')
    owner=guard_owner(request['lock']);launcher=request['launcher'];selected=request['client']
    if (not isinstance(launcher,dict) or launcher.get('uids')!=[owner['uid']]*4 or launcher.get('boot')!=owner['boot']
            or (selected is not None and (not isinstance(selected,dict) or selected.get('uids')!=[0]*4
                                          or selected.get('boot')!=owner['boot']))):
        raise ValueError('native private-helper lease changed its original caller or root workflow role')
    path='/usr/lib/lurker/bin/lurker-helper';sha=request['helper_sha256']
    executable=trusted_process_executable(launcher['pid'],path,sha)
    if not linux_helper_run_role(launcher['pid'],False):raise ValueError('original caller is not the installed helper run role')
    observation={name:request[name] for name in ('schema','lock','image','expected_image','loop')}
    loop=observe_linux_loop(observation)
    entries=[entry for entry in Path('/proc').iterdir() if entry.name.isascii() and entry.name.isdecimal()]
    if len(entries)>100000:raise ValueError('native private-helper inventory exceeds its process bound')
    candidates=[]
    for entry in entries:
        try:
            if os.readlink(entry/'exe')==path:candidates.append(int(entry.name))
        except (FileNotFoundError,ProcessLookupError):continue
    if len(candidates)>128:raise ValueError('native installed-helper inventory exceeds its role bound')
    workflows=[];helpers=[]
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    for pid in candidates:
        try:
            original=linux_process_identity(pid)
            if original['uids']!=[0]*4 or original['state'] in {'Z','X','x'}:continue
            admitted=trusted_process_executable(pid,path,sha)
            if admitted!=executable:raise ValueError('native helper roles execute different installed inodes')
            if linux_helper_run_role(pid,True):
                if selected is not None and stable(original)!=stable(selected):continue
                try:ancestry=linux_original_ancestry(original,launcher,owner['uid'])
                except ValueError:continue  # An unrelated installed workflow supplies no ancestry authority.
                workflows.append((original,ancestry))
            else:
                endpoint=linux_helper_lease_role(pid,0)
                if endpoint is not None:helpers.append((original,endpoint))
        except (FileNotFoundError,ProcessLookupError):continue
    matches=[]
    for client,ancestry in workflows:
        for helper,endpoint in helpers:
            if helper['ppid']!=client['pid']:continue
            try:proof=linux_lease_source_peer(client,helper,request['expected_image'],loop)
            except ValueError:continue  # A different source or connected peer cannot establish this lease.
            matches.append(proof|{'launcher':launcher,'executable':executable,'ancestry':ancestry,'endpoint':endpoint})
    if len(matches)!=1:raise ValueError('native private helper has no unique original workflow source lease')
    proof=matches[0];client=proof['client'];helper=proof['helper'];watcher=request['watcher'];witness=None
    if watcher is not None:
        if (not isinstance(watcher,dict) or set(watcher)!={'process','client_fd','helper_fd'}
                or not isinstance(watcher['process'],dict) or watcher['process'].get('uids')!=[owner['uid']]*4
                or watcher['process'].get('pid')!=launcher.get('ppid') or watcher['client_fd']==watcher['helper_fd']):
            raise ValueError('native private-helper handles do not belong to the original JSON guardian')
        witness={role:linux_pidfd_witness(watcher['process'],watcher[role+'_fd'],original)
                 for role,original in (('client',client),('helper',helper))}
    guard_owner(owner)
    if (observe_linux_loop(observation)!=loop
            or any(trusted_process_executable(original['pid'],path,sha)!=executable for original in (launcher,client,helper))
            or not linux_helper_run_role(launcher['pid'],False) or not linux_helper_run_role(client['pid'],True)
            or linux_helper_lease_role(helper['pid'],0)!=proof['endpoint']
            or [stable(item) for item in linux_original_ancestry(client,launcher,owner['uid'])]
               !=[stable(item) for item in proof['ancestry']]):
        raise ValueError('original private-helper workflow, ancestry or lease changed during admission')
    repeated=linux_lease_source_peer(client,helper,request['expected_image'],loop)
    if stable(repeated['client'])!=stable(client) or stable(repeated['helper'])!=stable(helper):
        raise ValueError('original private-helper process changed after admission')
    for name in ('source','loop','source_fds','loop_fds','control'):
        if repeated[name]!=proof[name]:raise ValueError('original private-helper descriptors or connected peer changed')
    return loop|{'lease':proof|{'watcher':witness}}


def administrator_helper_lease_source():
    source=lease_primitives_source()+'\n'+'\n'.join(inspect.getsource(function) for function in
              (trusted_process_executable,linux_helper_run_role,linux_helper_lease_role,linux_original_ancestry,
               linux_pidfd_witness,observe_helper_loop_lease))
    source+='''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('native private-helper lease request exceeds its byte bound')
 print(json.dumps(observe_helper_loop_lease(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native private-helper lease admission refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native private-helper lease source exceeds its byte bound')
    return source
