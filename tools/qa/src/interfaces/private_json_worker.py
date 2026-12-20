"""Detached private-stdin guardian; raw requests and output never enter a file."""

import base64
import os
from pathlib import Path
import select
import subprocess
import sys
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, read_json
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import utc_now, utc_text
from .helper_response import helper_response_facts
from lurker_lab.suites.schema import timestamp
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.suites.storage.storage_helper_input import LinuxHelperInputAuthority
from .helper_create_client import HelperCreateObserverClient,validate_helper_create_request
from .helper_open_client import HelperOpenObserverClient,validate_helper_open_request


PRIVATE_JSON_LOG=b'Native helper request and output are withheld.\n'
CHILD_BOOTSTRAP='''import os,sys
gate=int(sys.argv[1])
if os.read(gate,1)!=b'X':os._exit(125)
os.close(gate)
try:os.execve(sys.argv[2],sys.argv[2:],os.environ)
except BaseException:os._exit(127)
'''


def helper_input(request):
    if not isinstance(request,dict) or request.get('action') not in {'create','mount','unmount'}:
        raise ValueError('private helper input requires a declared storage action')
    value=request.get('passphrase')
    if request['action']=='unmount':
        if value is not None:raise ValueError('normal helper close must not receive a credential')
        credentials=[]
    else:
        if (not isinstance(value,str) or not 16<=len(value)<=64 or not value.isascii()
                or any(ord(char)<32 or ord(char)>126 for char in value)):
            raise ValueError('private helper input lacks its bounded test passphrase')
        credentials=[value.encode('ascii')]
    data=json_bytes(request)
    if len(data)>16384:raise ValueError('private helper input exceeds its byte bound')
    return data,credentials


def serve(root, data, credentials):
    root=Path(root);intent=read_json(root/'intent.json')
    guardian={'pid':os.getpid(),'signature':process_identity(os.getpid(),'UTC'),'signature_tz':'UTC'}
    if guardian!=read_json(root/'launcher.json') or not guardian['signature'] or (root/'result.json').exists():
        raise ValueError('private JSON guardian changed its original launch identity')
    atomic_json(root/'guardian.json',guardian)
    started,beginning=utc_now(),time.monotonic()
    remaining=(timestamp(intent['deadline'])-started).total_seconds()
    if remaining<=0:raise ValueError('private helper deadline passed before dispatch')
    deadline=beginning+remaining
    authority=(LinuxHelperInputAuthority(intent['helper_admission'],root,intent['deadline'])
               if 'helper_admission' in intent else None)
    observer_context=None;lifetime_observer=None;observer_kind=None
    for kind,validator in (('create',validate_helper_create_request),('open',validate_helper_open_request)):
        if 'helper_'+kind in intent:
            if authority is None or observer_kind is not None:
                raise ValueError('one helper lifetime observer requires installed helper input admission')
            observer_kind=kind
            observer_context=validator(load_json(data),intent['helper_'+kind],intent['helper_admission'])
    if authority is not None and intent['argv']!=['/usr/lib/lurker/bin/lurker-helper','run']:
        raise ValueError('private JSON guardian changed its installed helper run command')
    gate_in,gate_out=os.pipe()
    try:
        process=subprocess.Popen([sys.executable,'-I','-S','-B','-c',CHILD_BOOTSTRAP,str(gate_in),*intent['argv']],
                    cwd=intent['cwd'],env=intent['environment'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,pass_fds=(gate_in,),start_new_session=True,close_fds=True)
    except BaseException:
        os.close(gate_in);os.close(gate_out)
        raise
    os.close(gate_in)
    identity={'pid':process.pid,'signature':None,'signature_tz':'UTC'}
    atomic_json(root/'child-launch.json',identity)
    buffers={'stdout':bytearray(),'stderr':bytearray()}
    pending=memoryview(data);input_complete=False;failure=None;captured=0
    input_authorized=authority is None
    readers={process.stdout:'stdout',process.stderr:'stderr'}
    for stream in (*readers,process.stdin):os.set_blocking(stream.fileno(),False)

    def pump(wait, capture):
        nonlocal pending,input_complete,failure,captured
        if lifetime_observer is not None:
            lifetime_observer.poll()
            if lifetime_observer.failure is not None:failure=failure or 'helper-'+observer_kind+'-unproven'
        writing=[process.stdin] if input_authorized and not process.stdin.closed else []
        if not readers and not writing:
            time.sleep(wait);return
        ready,writable,_=select.select(list(readers),writing,[],wait)
        for stream in writable:
            try:count=os.write(stream.fileno(),pending[:65536])
            except BlockingIOError:continue
            except BrokenPipeError:
                failure=failure or 'input-closed';pending=memoryview(b'');process.stdin.close();continue
            if count<=0:raise ValueError('private helper input did not advance')
            pending=pending[count:]
            if not pending:
                input_complete=True;process.stdin.close()
        for stream in ready:
            try:chunk=os.read(stream.fileno(),65536)
            except BlockingIOError:continue
            if not chunk:
                readers.pop(stream);stream.close();continue
            if capture:
                captured+=len(chunk);buffer=buffers[readers[stream]]
                available=65536-len(buffer);buffer.extend(chunk[:available])
                if len(chunk)>available:failure=failure or 'output-limit'
                if any(secret in buffer for secret in credentials):failure='credential-exposed'

    try:
        identity['signature']=process_identity(process.pid,'UTC')
        if not identity['signature']:raise ValueError('private helper child lacks its gated native birth')
        atomic_json(root/'child.json',identity)
        atomic_json(root/'exec-intent.json',{'schema':1,'process':identity,'input_policy':'private-memory-pipe'})
        native_guardian=native_child=None
        if authority is not None:
            native_guardian=linux_process_identity(os.getpid());native_child=linux_process_identity(process.pid)
            atomic_json(root/'native-guardian.json',native_guardian);atomic_json(root/'native-child.json',native_child)
        if os.write(gate_out,b'X')!=1:raise ValueError('private helper gate was incomplete')
        os.close(gate_out);gate_out=None
        if authority is not None:
            try:
                authority.admit(native_guardian,native_child)
                if observer_context is not None:
                    observer_type=HelperCreateObserverClient if observer_kind=='create' else HelperOpenObserverClient
                    lifetime_observer=observer_type(intent['helper_admission'],observer_context,root,intent['deadline'],
                                                               native_guardian,native_child)
                    lifetime_observer.start()
                input_authorized=True
            except (OSError,ValueError,RuntimeError,TypeError):
                # This request has never been authorized. In particular, the
                # final original-pipe drain must not complete its pending input.
                failure='helper-'+observer_kind+'-input-refused' if authority.proof is not None and observer_context is not None else 'helper-input-refused'
                pending=memoryview(b'');process.stdin.close()
        while True:
            if time.monotonic()>=deadline:
                failure=failure or 'deadline';break
            pump(min(0.05,max(0,deadline-time.monotonic())),True)
            code=process.poll()
            if time.monotonic()>=deadline:failure=failure or 'deadline'
            if failure or (code is not None and not readers and process.stdin.closed):break
        code=process.poll()
        facts=helper_response_facts(bytes(buffers['stdout']),bytes(buffers['stderr']),credentials)
        if facts['credential_exposed']:failure='credential-exposed'
        if not failure and not input_complete:failure='input-incomplete'
        if not failure and not facts['response_valid']:failure='helper-response-invalid'
        if lifetime_observer is not None and not failure:
            if not lifetime_observer.finish(caller_reaped=code is not None,output_eof=not readers):
                failure='helper-'+observer_kind+'-unproven'
        input_processes=authority.active() if authority is not None else []
        observer_processes=lifetime_observer.active() if lifetime_observer is not None else []
        observer_proof=lifetime_observer.observation() if lifetime_observer is not None else None
        retained=(code is None or bool(readers) or not process.stdin.closed or bool(input_processes) or bool(observer_processes)
                  or observer_context is not None and (observer_proof is None or not observer_proof['valid']))
        atomic_bytes(root/'private-json.log',PRIVATE_JSON_LOG)
        result={'schema':1,'status':'timeout' if failure=='deadline' else 'protocol-error' if failure else 'completed',
                'exit':code,'protocol_valid':failure is None,'protocol_error':failure,'response':facts,
                'guardian':guardian,'process':identity,'retained':retained,'input_complete':input_complete,
                'output_eof':not readers,'started':utc_text(started),'ended':utc_text(utc_now()),
                'deadline':intent['deadline'],'duration_ms':max(0,int((time.monotonic()-beginning)*1000)),
                'captured_native_bytes':captured,'log':str(root/'private-json.log'),'output_policy':'withhold'}
        if authority is not None:result.update(helper_input=authority.proof,helper_input_processes=input_processes)
        if observer_context is not None:
            result.update({'helper_'+observer_kind+'_lifetime':observer_proof,'helper_'+observer_kind+'_processes':observer_processes})
        atomic_json(root/'result.json',result)
        # A closed observation is immutable. Continue only the original input
        # and drain late output in memory until every original pipe is closed.
        while process.poll() is None or readers or not process.stdin.closed:pump(0.05,False)
        process.wait()
        if authority is not None:authority.wait()
        if lifetime_observer is not None:lifetime_observer.wait()
        if retained:
            atomic_json(root/'eventual.json',{'schema':1,'exit':process.returncode,'process':identity,
                                             'output_eof':True,'ended':utc_text(utc_now())})
    finally:
        if gate_out is not None:
            os.close(gate_out);gate_out=None
        if not input_authorized and not process.stdin.closed:
            pending=memoryview(b'');process.stdin.close()
        while process.poll() is None or readers or not process.stdin.closed:
            try:pump(0.05,False)
            except OSError:time.sleep(0.05)
        process.wait()
        if authority is not None:authority.wait()
        if lifetime_observer is not None:lifetime_observer.wait()
        atomic_json(root/'child-terminal.json',{'schema':1,'process':identity,'exit':process.returncode,'output_eof':True})


def main():
    root=Path(sys.argv[1])
    try:
        packet=sys.stdin.buffer.read(32769)
        if len(packet)>32768:raise ValueError('private helper control exceeds its bound')
        value=load_json(packet)
        if not isinstance(value,dict) or set(value)!={'stdin_base64'} or not isinstance(value['stdin_base64'],str):
            raise ValueError('private helper control has unknown fields')
        data=base64.b64decode(value['stdin_base64'],validate=True)
        if len(data)>16384:raise ValueError('private helper input exceeds its bound')
        canonical,credentials=helper_input(load_json(data))
        if canonical!=data:raise ValueError('private helper input changed its canonical packet')
        serve(root,data,credentials)
        return 0
    except BaseException as error:
        atomic_json(root/'guardian-error.json',{'schema':1,'error_type':type(error).__name__})
        return 125


if __name__=='__main__':raise SystemExit(main())
