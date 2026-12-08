"""Discover a live installed helper's loop from its original readable source FD."""

import inspect

from .linux_guard import guard_owner
from .linux_helper_lease import (administrator_helper_lease_source,linux_helper_run_role,observe_helper_loop_lease)
from .linux_lease_admission import linux_helper_lease_role,trusted_process_executable
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_fds import linux_process_descriptors
from .linux_process_identity import linux_process_identity


def observe_helper_source_lease(request):
    import os
    from pathlib import Path
    import re
    if (not isinstance(request,dict)
            or set(request)!={'schema','lock','image','expected_image','launcher','client','helper_sha256','watcher'}
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['helper_sha256'],str) or re.fullmatch('[a-f0-9]{64}',request['helper_sha256']) is None):
        raise ValueError('native helper source discovery differs from its fixed request')
    owner=guard_owner(request['lock']);launcher=request['launcher'];selected=request['client'];source=request['expected_image']
    if (not isinstance(source,dict) or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
            or any(type(value) is not int or value<0 for value in source.values())
            or not source['device'] or not source['inode'] or source['mode']!=0o100600 or source['uid']!=owner['uid']
            or source['links']!=1 or source['bytes']!=536870912
            or not isinstance(launcher,dict) or launcher.get('uids')!=[owner['uid']]*4 or launcher.get('boot')!=owner['boot']
            or (selected is not None and (not isinstance(selected,dict) or selected.get('uids')!=[0]*4 or selected.get('boot')!=owner['boot']))):
        raise ValueError('native helper source discovery changed its original image or process role')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    current=linux_process_identity(launcher['pid'])
    if stable(current)!=stable(launcher) or current['state'] in {'Z','X','x'}:
        raise ValueError('native helper source discovery changed its original caller birth')
    path='/usr/lib/lurker/bin/lurker-helper';sha=request['helper_sha256']
    executable=trusted_process_executable(launcher['pid'],path,sha)
    if not linux_helper_run_role(launcher['pid'],False):raise ValueError('source discovery caller is not the installed helper run role')
    entries=[entry for entry in Path('/proc').iterdir() if entry.name.isascii() and entry.name.isdecimal()]
    if len(entries)>100000:raise ValueError('native helper source discovery exceeds its process bound')
    candidates=[]
    for entry in entries:
        try:
            if os.readlink(entry/'exe')==path:candidates.append(int(entry.name))
        except (FileNotFoundError,ProcessLookupError):continue
    if len(candidates)>128:raise ValueError('native helper source discovery exceeds its installed-role bound')
    matches={};units=set()
    for pid in candidates:
        try:
            helper=linux_process_identity(pid)
            if (helper['uids']!=[0]*4 or helper['state'] in {'Z','X','x'} or helper['boot']!=owner['boot']
                    or helper['namespaces']!=launcher['namespaces']):continue
            if trusted_process_executable(pid,path,sha)!=executable:raise ValueError('source discovery helper executes a different installed inode')
            endpoint=linux_helper_lease_role(pid,0)
            if endpoint is None:continue
            client=linux_process_identity(helper['ppid'])
            if (client['uids']!=[0]*4 or client['state'] in {'Z','X','x'}
                    or (selected is not None and stable(client)!=stable(selected))):continue
            if trusted_process_executable(client['pid'],path,sha)!=executable:
                raise ValueError('source discovery workflow executes a different installed inode')
            if not linux_helper_run_role(client['pid'],True):continue
            try:linux_original_ancestry(client,launcher,owner['uid'])
            except ValueError:continue  # Unrelated installed workflows supply no authority over this image.
            descriptors=linux_process_descriptors(pid)
            if not any(entry['kind']=='regular' and {key:entry[key] for key in source}==source
                       and not entry['flags']&0x200000 and entry['flags']&os.O_ACCMODE in {os.O_RDONLY,os.O_RDWR}
                       for entry in descriptors):continue
            loops={os.minor(entry['rdevice']) for entry in descriptors if entry['kind']=='block'
                   and type(entry['rdevice']) is int and entry['rdevice']>0 and os.major(entry['rdevice'])==7
                   and not entry['flags']&0x200000 and entry['flags']&os.O_ACCMODE==os.O_RDWR}
            for unit in sorted(loops):
                if not 0<=unit<=9999999:raise ValueError('native helper loop number exceeds its device bound')
                units.add(unit)
                if len(units)>128:raise ValueError('native helper source discovery exceeds its loop bound')
                try:value=observe_helper_loop_lease(request|{'loop':'/dev/loop'+str(unit),'client':client})
                except ValueError:continue  # A block descriptor alone proves neither backing source nor connected peer.
                proof=value['lease']
                if (stable(proof['client'])!=stable(client) or stable(proof['helper'])!=stable(helper)
                        or proof['endpoint']!=endpoint):
                    raise ValueError('source discovery changed its original workflow or lease child')
                matches[(client['pid'],helper['pid'],unit)]=value
        except (FileNotFoundError,ProcessLookupError):continue
    if len(matches)!=1:raise ValueError('native helper source has no unique live installed source/loop/peer proof')
    guard_owner(owner)
    return next(iter(matches.values()))


def administrator_helper_source_lease_source():
    source=administrator_helper_lease_source().rsplit('\ntry:\n raw=',1)[0]+'\n'+inspect.getsource(observe_helper_source_lease)
    source+='''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('native helper source request exceeds its byte bound')
 print(json.dumps(observe_helper_source_lease(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native helper source-lease discovery refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native helper source observer exceeds its byte bound')
    return source
