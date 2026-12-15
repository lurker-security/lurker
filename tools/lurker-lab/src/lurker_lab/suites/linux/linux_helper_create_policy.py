"""Read one installed helper's native create candidate and original root-owned stage."""

import inspect

from lurker_lab.suites.bundles import load_json
from .linux_cryptsetup_policy import cryptsetup_policy_primitives_source,native_cryptsetup_tool
from .linux_guard import guard_owner,root_path
from .linux_helper_crypto_policy import cryptsetup_helper_create_policy
from .linux_helper_lease import linux_helper_run_role
from .linux_lease_admission import trusted_process_executable
from .linux_loop_identity import storage_source_record
from .linux_process_ancestry import linux_original_ancestry
from .linux_process_fds import linux_process_descriptors
from .linux_process_identity import linux_original_process_absence
from .linux_storage_fixture import STORAGE_FIXTURE_BASE
from lurker_lab.common.mount_paths import mount_root_metadata,open_mount_directory


def helper_create_fixture(image,owner):
    from pathlib import Path
    import re
    if not isinstance(image,str):raise ValueError('helper create requires its protected original fixture image')
    match=re.fullmatch(re.escape(STORAGE_FIXTURE_BASE)+r'/([a-f0-9]{32})/source/image',image)
    if match is None:raise ValueError('helper create image is outside its protected fixture namespace')
    prefix=root_path(Path(STORAGE_FIXTURE_BASE)/match[1],True)
    claim=load_json(root_path(prefix/'journal/claim.json').read_bytes())
    state=load_json(root_path(prefix/'journal/state.json').read_bytes())
    if (not isinstance(claim,dict) or not isinstance(state,dict) or type(claim.get('schema')) is not int or claim['schema']!=1
            or claim.get('scope')!='installed-storage-fixture' or claim.get('lock')!=owner
            or claim.get('transaction')!=match[1] or claim.get('image')!=image
            or claim.get('source_parent')!=str(prefix/'source') or claim.get('source') is not None or claim.get('profile') is not None
            or type(state.get('schema')) is not int or state['schema']!=1 or state.get('status')!='prepared'
            or type(state.get('next_phase')) is not int or state['next_phase']!=0):
        raise ValueError('helper create fixture is not its original unbound preparation')
    return claim


def helper_create_stage(image,stage,workflow,claim):
    import os
    from pathlib import Path
    import re
    image=Path(image)
    if (not isinstance(stage,str) or len(os.fsencode(stage))>4096 or any(ord(char)<32 for char in stage)
            or str(Path(stage))!=stage or Path(stage).parent!=image.parent
            or re.fullmatch(re.escape('.'+image.name+'.lurker-tmp-'+str(workflow['pid'])+'-')
                            +r'[1-9][0-9]{0,29}-(?:0|[1-9][0-9]{0,3})',Path(stage).name) is None
            or int(Path(stage).name.rsplit('-',1)[1])>=1024):
        raise ValueError('helper create changed its original root workflow publication stage')
    parent=open_mount_directory(str(image.parent));descriptor=None
    try:
        if mount_root_metadata(os.fstat(parent))!=claim['source_parent_identity']:
            raise ValueError('helper create changed its original private source parent')
        if os.path.lexists(image):raise ValueError('helper create image was already published before invocation admission')
        descriptor=os.open(Path(stage).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        before=storage_source_record(os.fstat(descriptor))
        if (before['mode']!=0o100600 or before['uid']!=0 or before['gid']!=0 or before['links']!=1 or before['bytes']!=536870912):
            raise ValueError('helper create stage is not its original private root-owned smoke source')
        # Noninteractive formatting can update timestamps during admission.
        # Device, inode, size, ownership, mode and link count remain fixed.
        if (storage_source_record(os.stat(Path(stage).name,dir_fd=parent,follow_symlinks=False))!=before
                or storage_source_record(os.fstat(descriptor))!=before
                or mount_root_metadata(os.fstat(parent))!=claim['source_parent_identity']):
            raise ValueError('helper create stage changed during source observation')
        return before
    finally:
        if descriptor is not None:os.close(descriptor)
        os.close(parent)


def observe_helper_create_invocation(request):
    import os
    import re
    required={'schema','lock','image','stage','expected_source','launcher','workflow','crypto','phase','helper_sha256','previous_format'}
    if (not isinstance(request,dict) or set(request)!=required or type(request['schema']) is not int or request['schema']!=1
            or request['phase'] not in {'format','initialize'} or not isinstance(request['helper_sha256'],str)
            or re.fullmatch('[a-f0-9]{64}',request['helper_sha256']) is None):
        raise ValueError('helper create invocation differs from its fixed metadata request')
    owner=guard_owner(request['lock']);launcher,workflow,crypto=(request[name] for name in ('launcher','workflow','crypto'))
    if (any(not isinstance(original,dict) or original.get('boot')!=owner['boot'] for original in (launcher,workflow,crypto))
            or launcher.get('uids')!=[owner['uid']]*4 or any(original.get('uids')!=[0]*4 for original in (workflow,crypto))
            or len({original.get('pid') for original in (launcher,workflow,crypto)})!=3):
        raise ValueError('helper create changed an original caller, workflow or crypto credential role')
    path='/usr/lib/lurker/bin/lurker-helper';sha=request['helper_sha256']
    installed=trusted_process_executable(launcher['pid'],path,sha)
    if (trusted_process_executable(workflow['pid'],path,sha)!=installed
            or not linux_helper_run_role(launcher['pid'],False) or not linux_helper_run_role(workflow['pid'],True)):
        raise ValueError('helper create does not have its admitted installed run roles')
    ancestry=linux_original_ancestry(crypto,launcher,owner['uid'])
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    if [stable(value) for value in ancestry].count(stable(workflow))!=1:
        raise ValueError('native crypto process is outside the original root helper workflow')
    previous=request['previous_format'];absence=None
    if request['phase']=='initialize':
        if (not isinstance(previous,dict) or previous.get('uids')!=[0]*4 or previous.get('boot')!=owner['boot']
                or previous.get('namespaces')!=launcher.get('namespaces') or previous.get('pid')==crypto['pid']
                or not isinstance(request['expected_source'],dict)):
            raise ValueError('helper initialization requires its previously bound original format process and source')
        absence=linux_original_process_absence(previous)
        if not absence['original_absent']:raise ValueError('original helper formatter remains present before initialization')
    elif previous is not None:raise ValueError('helper format cannot substitute an earlier completion record')
    claim=helper_create_fixture(request['image'],owner)
    source=helper_create_stage(request['image'],request['stage'],workflow,claim)
    if request['expected_source'] is not None and source!=request['expected_source']:
        raise ValueError('helper create changed its previously bound staged source')
    tool=native_cryptsetup_tool();executable=trusted_process_executable(crypto['pid'],tool['path'],tool['sha256'])
    def arguments():
        descriptor=os.open('/proc/'+str(crypto['pid'])+'/cmdline',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:raw=os.read(descriptor,16385)
        finally:os.close(descriptor)
        if len(raw)>16384 or not raw.endswith(b'\0'):raise ValueError('helper crypto arguments are incomplete or oversized')
        return raw[:-1].split(b'\0')
    policy=cryptsetup_helper_create_policy(arguments(),request['stage'],request['phase'])
    descriptors=linux_process_descriptors(crypto['pid'])
    source_fds=[entry['fd'] for entry in descriptors if entry['kind']=='regular'
                and {key:entry[key] for key in source}==source and not entry['flags']&0x200000]
    if (cryptsetup_helper_create_policy(arguments(),request['stage'],request['phase'])!=policy
            or helper_create_fixture(request['image'],owner)!=claim
            or helper_create_stage(request['image'],request['stage'],workflow,claim)!=source
            or [stable(value) for value in linux_original_ancestry(crypto,launcher,owner['uid'])]!=[stable(value) for value in ancestry]
            or trusted_process_executable(crypto['pid'],tool['path'],tool['sha256'])!=executable
            or any(trusted_process_executable(original['pid'],path,sha)!=installed for original in (launcher,workflow))
            or not linux_helper_run_role(launcher['pid'],False) or not linux_helper_run_role(workflow['pid'],True)):
        raise ValueError('helper create invocation changed its original source, roles, options or ancestry')
    guard_owner(owner)
    return {'schema':1,'system':'Linux','boot':owner['boot'],'scope':'helper-create-invocation-candidate',
            'launcher':launcher,'workflow':workflow,'crypto':crypto,'ancestry':ancestry,'helper_executable':installed,
            'crypto_executable':executable,'source':source,'source_fds':source_fds,'policy':policy,
            'invocation_policy_proven':True,'format_completion_proven':False,'previous_format_absence':absence}


def administrator_helper_create_policy_source():
    source=cryptsetup_policy_primitives_source()+'\nSTORAGE_FIXTURE_BASE='+repr(STORAGE_FIXTURE_BASE)+'\n'
    source+='\n'.join(inspect.getsource(function) for function in (linux_helper_run_role,mount_root_metadata,
           cryptsetup_helper_create_policy,helper_create_fixture,helper_create_stage,observe_helper_create_invocation))
    source+='''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('helper create metadata request exceeds its byte bound')
 print(json.dumps(observe_helper_create_invocation(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native helper create policy refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('helper create policy program exceeds its byte bound')
    return source
