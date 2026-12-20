"""Launch an original private JSON guardian and publish only bounded helper facts."""

import base64
from datetime import timedelta
import json
import os
from pathlib import Path
import platform
import subprocess
import select
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.commands import BUILD_ENVIRONMENT, utc_now, utc_text
from .private_json_worker import PRIVATE_JSON_LOG, helper_input
from .private_json_facts import admit_private_json_result, private_observation_record, private_process_identity
from lurker_lab.suites.storage.storage_helper_input import validate_helper_admission
from .helper_create_client import validate_helper_create_request
from .helper_open_client import validate_helper_open_request
from lurker_lab.suites.schema import digest, integer, sequence, text, timestamp


_guardians={}


def retained_json_guardians():
    active=[]
    for pid,process in list(_guardians.items()):
        if process.poll() is None:active.append(pid)
        else:del _guardians[pid]
    return active


def execute_private_json(argv, cwd, environment, root, timeout_seconds, round_deadline, *, request,
                         python, tools_archive, tools_sha256, helper_admission=None, helper_create=None, helper_open=None):
    data,credentials=helper_input(request)
    sequence(argv,text);integer(timeout_seconds,1)
    if not argv or not Path(argv[0]).is_absolute() or not Path(python).is_absolute():
        raise ValueError('private helper command requires explicit absolute executables')
    if helper_admission is not None:
        helper_admission=validate_helper_admission(helper_admission)
        if (argv!=['/usr/lib/lurker/bin/lurker-helper','run'] or platform.system()!='Linux'
                or os.getuid()!=os.geteuid() or os.geteuid()==0 or helper_admission['lock']['uid']!=os.getuid()):
            raise ValueError('installed helper input admission requires the fixed private JSON run command')
    if helper_create is not None and helper_open is not None:raise ValueError('one request cannot select two helper lifetime observers')
    if helper_create is not None:
        if helper_admission is None:raise ValueError('helper create observation requires installed input admission')
        helper_create=validate_helper_create_request(request,helper_create,helper_admission)
    if helper_open is not None:
        if helper_admission is None:raise ValueError('helper open observation requires installed input admission')
        helper_open=validate_helper_open_request(request,helper_open,helper_admission)
    if not isinstance(environment,dict) or set(environment)-BUILD_ENVIRONMENT:
        raise ValueError('private helper environment contains an unapproved variable')
    for value in environment.values():
        if not isinstance(value,str) or '\0' in value:raise ValueError('invalid private helper environment')
    public=[*argv,*environment.values(),str(cwd),str(root),str(python),str(tools_archive)]
    if helper_admission is not None:public.append(json_bytes(helper_admission).decode())
    if helper_create is not None:public.append(json_bytes(helper_create).decode())
    if helper_open is not None:public.append(json_bytes(helper_open).decode())
    for secret in credentials:
        forms=(secret.decode('ascii'),json.dumps(secret.decode('ascii'))[1:-1])
        if any(form in value for form in forms for value in public):
            raise ValueError('private helper credential occurs in public command inputs')
    if sha256_file(tools_archive)!=digest(tools_sha256):raise ValueError('private JSON guardian archive changed')
    started=utc_now();deadline=min(started+timedelta(seconds=timeout_seconds),timestamp(round_deadline))
    if deadline<=started:raise ValueError('private helper deadline passed before launch')
    root=Path(root);private_directory(root.parent);root.mkdir(mode=0o700)
    actual_env=environment|{'LC_ALL':'C','LANG':'C','TZ':'UTC','TERM':'dumb'}
    intent={'schema':1,'argv':argv,'cwd':str(Path(cwd).resolve()),'environment':actual_env,
            'started':utc_text(started),'deadline':utc_text(deadline),'timeout_seconds':timeout_seconds,
            'input_policy':'private-memory-pipe','output_policy':'withhold','projection':'operation-response-v1',
            'tools_sha256':tools_sha256}
    if helper_admission is not None:intent['helper_admission']=helper_admission
    if helper_create is not None:intent['helper_create']=helper_create
    if helper_open is not None:intent['helper_open']=helper_open
    atomic_json(root/'intent.json',intent)
    code='import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.interfaces.private_json_worker import main;raise SystemExit(main())'
    process=subprocess.Popen([python,'-I','-B','-c',code,str(tools_archive),str(root)],stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=cwd,env=actual_env,
                start_new_session=True,close_fds=True)
    identity={'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
    atomic_json(root/'launcher.json',identity);_guardians[process.pid]=process
    if not identity['signature']:
        process.stdin.close()
        raise ValueError('private JSON guardian has no original gated native birth')
    # The guardian waits for EOF. Its native birth is saved before any request
    # is sent. Neither the raw packet nor its credential digest is persisted.
    packet=json_bytes({'stdin_base64':base64.b64encode(data).decode('ascii')})
    pending=memoryview(packet);os.set_blocking(process.stdin.fileno(),False)
    try:
        while pending and utc_now()<deadline and process.poll() is None:
            if not select.select([],[process.stdin],[],0.05)[1]:continue
            try:count=os.write(process.stdin.fileno(),pending)
            except BlockingIOError:continue
            except BrokenPipeError:break
            if count<=0:break
            pending=pending[count:]
    finally:process.stdin.close()
    observation_deadline=time.monotonic()+max(0,(deadline-utc_now()).total_seconds())+3
    path=root/'result.json'
    while not path.is_file() and time.monotonic()<observation_deadline:
        if process.poll() is not None:break
        time.sleep(0.01)
    result=private_observation_record(path)
    child=private_observation_record(root/'child.json')
    valid=admit_private_json_result(result,root,identity,intent['deadline'],child,helper_admission=helper_admission,helper_create=helper_create,helper_open=helper_open)
    if not valid:
        if not private_process_identity(child):child=identity
        result={'schema':1,'status':'observer-timeout','exit':None,'protocol_valid':False,
                'protocol_error':'guardian-observation-unavailable','guardian':identity,'process':child,
                'retained':True,'input_complete':False,'output_eof':False,'response':None,
                'started':intent['started'],'ended':utc_text(utc_now()),'deadline':intent['deadline'],
                'duration_ms':timeout_seconds*1000,'captured_native_bytes':0,'output_policy':'withhold'}
        if helper_admission is not None:result.update(helper_input=None,helper_input_processes=[])
        if helper_create is not None:result.update(helper_create_lifetime=None,helper_create_processes=[])
        if helper_open is not None:result.update(helper_open_lifetime=None,helper_open_processes=[])
    if not result['retained']:
        try:
            process.wait(timeout=3)
            del _guardians[process.pid]
            if process.returncode!=0:
                result=result|{'status':'protocol-error','protocol_valid':False,
                              'protocol_error':'guardian-exit-failed','retained':True}
        except subprocess.TimeoutExpired:
            result=result|{'status':'observer-timeout','protocol_valid':False,
                          'protocol_error':'guardian-exit-unconfirmed','retained':True}
    atomic_bytes(root/'observed.log',PRIVATE_JSON_LOG)
    result=result|{'argv':argv,'log':str(root/'observed.log')}
    atomic_json(root/'observation.json',result)
    return result
