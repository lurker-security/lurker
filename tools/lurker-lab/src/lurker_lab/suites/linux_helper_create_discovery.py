"""Find an S04 create candidate from original installed roles and private staging."""

import inspect

from .linux_guard import guard_owner
from .linux_helper_create_policy import (administrator_helper_create_policy_source, helper_create_fixture,
                                         helper_create_stage, observe_helper_create_invocation)
from .linux_helper_lease import linux_helper_run_role
from .linux_cryptsetup_policy import native_cryptsetup_tool
from .linux_lease_admission import trusted_process_executable
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_identity import linux_process_identity
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory


def helper_create_process_candidates(paths):
    import os
    from pathlib import Path
    entries=[entry for entry in Path('/proc').iterdir() if entry.name.isascii() and entry.name.isdecimal()]
    if len(entries)>100000:raise ValueError('helper create process inventory exceeds its bound')
    candidates={path:[] for path in paths}
    for entry in entries:
        try:path=os.readlink(entry/'exe')
        except (FileNotFoundError,ProcessLookupError):continue
        if path in candidates:
            candidates[path].append(int(entry.name))
            if len(candidates[path])>128:raise ValueError('helper create installed-role inventory exceeds its bound')
    return candidates


def helper_create_stage_candidate(image,workflow,claim):
    import os
    from pathlib import Path
    import re
    descriptor=open_mount_directory(str(Path(image).parent))
    try:
        if mount_root_metadata(os.fstat(descriptor))!=claim['source_parent_identity']:
            raise ValueError('helper create discovery changed its original source parent')
        names=os.listdir(descriptor)
        if len(names)>1024:raise ValueError('helper create staging inventory exceeds its bound')
        pattern=re.escape('.'+Path(image).name+'.lurker-tmp-'+str(workflow['pid'])+'-')+r'[1-9][0-9]{0,29}-(?:0|[1-9][0-9]{0,3})'
        matches=[name for name in names if re.fullmatch(pattern,name)]
        if len(matches)>1:raise ValueError('helper create has ambiguous original workflow stages')
        if not matches:return None
        stage=str(Path(image).parent/matches[0])
        helper_create_stage(image,stage,workflow,claim)
        return stage
    finally:os.close(descriptor)


def discover_helper_create_invocation(request):
    import re
    required={'schema','lock','image','expected_source','launcher','workflow','phase','helper_sha256','previous_format'}
    if (not isinstance(request,dict) or set(request)!=required or type(request['schema']) is not int or request['schema']!=1
            or request['phase'] not in {'format','initialize'} or not isinstance(request['helper_sha256'],str)
            or re.fullmatch('[a-f0-9]{64}',request['helper_sha256']) is None
            or (request['phase']=='format' and request['previous_format'] is not None)
            or (request['phase']=='initialize' and any(not isinstance(request[name],dict)
                                                     for name in ('workflow','expected_source','previous_format')))):
        raise ValueError('helper create discovery differs from its fixed phase request')
    owner=guard_owner(request['lock']);launcher=request['launcher'];selected=request['workflow']
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    if (not isinstance(launcher,dict) or launcher.get('uids')!=[owner['uid']]*4 or launcher.get('boot')!=owner['boot']
            or (selected is not None and (not isinstance(selected,dict) or selected.get('uids')!=[0]*4
                                         or selected.get('boot')!=owner['boot']))):
        raise ValueError('helper create discovery changed its original credential roles')
    current=linux_process_identity(launcher['pid'])
    if stable(current)!=stable(launcher) or current['state'] in {'Z','X','x'}:
        raise ValueError('helper create discovery changed its original caller birth')
    path='/usr/lib/lurker/bin/lurker-helper';sha=request['helper_sha256']
    installed=trusted_process_executable(launcher['pid'],path,sha)
    if not linux_helper_run_role(launcher['pid'],False):raise ValueError('helper create caller has a different installed run role')
    claim=helper_create_fixture(request['image'],owner);tool=native_cryptsetup_tool()
    candidates=helper_create_process_candidates((path,tool['path']));workflows=[]
    for pid in candidates[path]:
        try:
            original=linux_process_identity(pid)
            if (original['uids']!=[0]*4 or original['state'] in {'Z','X','x'} or original['boot']!=owner['boot']
                    or original['namespaces']!=launcher['namespaces']
                    or (selected is not None and stable(original)!=stable(selected))):continue
            if trusted_process_executable(pid,path,sha)!=installed:raise ValueError('helper create workflow changed its installed inode')
            if not linux_helper_run_role(pid,True):continue
            try:linux_original_ancestry(original,launcher,owner['uid'])
            except ValueError:continue  # An unrelated root workflow gives no authority over this case.
            workflows.append(original)
        except (FileNotFoundError,ProcessLookupError):continue
    if len(workflows)>1:raise ValueError('helper create has ambiguous original root workflows')
    if not workflows:return None  # Pending is neither process absence nor completed create.
    workflow=workflows[0]
    matches=[]
    for pid in candidates[tool['path']]:
        try:
            crypto=linux_process_identity(pid)
            if (crypto['uids']!=[0]*4 or crypto['state'] in {'Z','X','x'} or crypto['boot']!=owner['boot']
                    or crypto['namespaces']!=launcher['namespaces']):continue
            trusted_process_executable(pid,tool['path'],tool['sha256'])
            try:ancestry=linux_original_ancestry(crypto,launcher,owner['uid'])
            except ValueError:continue
            if [stable(value) for value in ancestry].count(stable(workflow))!=1:continue
            # The product writes random bytes before it starts cryptsetup.
            # A stage pathname during that write is not an invocation candidate.
            stage=helper_create_stage_candidate(request['image'],workflow,claim)
            if stage is None:continue
            value=observe_helper_create_invocation(request|{'stage':stage,'workflow':workflow,'crypto':crypto})
            matches.append(value)
        except (FileNotFoundError,ProcessLookupError):continue
    if len(matches)>1:raise ValueError('helper create has ambiguous native crypto candidates')
    guard_owner(owner)
    return matches[0] if matches else None


def administrator_helper_create_discovery_source():
    source=administrator_helper_create_policy_source().rsplit('\ntry:\n raw=',1)[0]+'\n'
    source+='\n'.join(inspect.getsource(function) for function in
                      (helper_create_process_candidates,helper_create_stage_candidate,discover_helper_create_invocation))
    source+='''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('helper create discovery request exceeds its byte bound')
 value=discover_helper_create_invocation(load_json(raw))
 print(json.dumps({'schema':1,'state':'candidate' if value is not None else 'pending','observation':value},sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native helper create discovery refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('helper create discovery program exceeds its byte bound')
    return source
