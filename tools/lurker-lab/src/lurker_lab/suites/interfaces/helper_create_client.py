"""Keep the fixed root create observer separate from private helper credentials."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import subprocess
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json,json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import utc_now
from .helper_create_facts import helper_create_completed_valid,helper_create_ready_valid,helper_process_record,same_helper_process
from lurker_lab.suites.linux.linux_guard import administrator_python,root_path
from lurker_lab.suites.linux.linux_helper_create_observer import administrator_helper_create_observer_source
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.suites.linux.linux_storage_fixture import STORAGE_FIXTURE_BASE
from lurker_lab.suites.schema import timestamp
from lurker_lab.suites.storage.storage_helper_input import validate_helper_admission
from lurker_lab.suites.storage.storage_commands import storage_helper_request


def validate_helper_create_context(value):
    if (not isinstance(value,dict) or set(value)!={'schema','image'} or type(value['schema']) is not int or value['schema']!=1
            or not isinstance(value['image'],str)
            or re.fullmatch(re.escape(STORAGE_FIXTURE_BASE)+r'/[a-f0-9]{32}/source/image',value['image']) is None):
        raise ValueError('helper lifetime observer requires its exact protected case image')
    return load_json(json_bytes(value))


def validate_helper_create_request(request,create,context):
    create=validate_helper_create_context(create);context=validate_helper_admission(context)
    if not isinstance(request,dict) or not isinstance(request.get('passphrase'),str):
        raise ValueError('helper lifetime observer requires the frozen private create request')
    expected=storage_helper_request(context['lock']['host_id'],'create',create['image'],
                                    '/lurker-lab-observer-unused-mount',request['passphrase'].encode('ascii'))
    if json_bytes(request)!=json_bytes(expected):raise ValueError('helper create request differs from its original observer image or profile')
    return create


class HelperCreateObserverClient:
    # These hooks select fixed code and validators. None are operator inputs.
    kind='create'

    def _activity(self,value):
        return validate_helper_create_context(value)

    def _ready_frame(self,value):
        return helper_create_ready_valid(value,self.context,self.guardian,self.launcher,self.deadline_text)

    def _completed_frame(self,value):
        return helper_create_completed_valid(value,self.context,self.ready)

    def _source(self):
        return administrator_helper_create_observer_source()

    def _request(self):
        return {'schema':1,'lock':self.context['lock'],'image':self.operation_context['image'],'guardian':self.guardian,
                'launcher':self.launcher,'helper_sha256':self.context['helper_sha256']}

    def __init__(self,context,create,root,deadline,guardian,launcher):
        self.context=validate_helper_admission(context);self.operation_context=self._activity(create)
        owner=self.context['lock'];namespaces=guardian.get('namespaces') if isinstance(guardian,dict) else None
        try:
            identities=(helper_process_record(guardian,owner,namespaces,owner['uid'])
                        and helper_process_record(launcher,owner,namespaces,owner['uid']))
        except (KeyError,TypeError,ValueError):identities=False
        if (platform.system()!='Linux' or os.getuid()!=os.geteuid() or os.geteuid()==0
                or not identities or os.getuid()!=self.context['lock']['uid'] or guardian.get('pid')!=os.getpid()
                or launcher.get('ppid')!=os.getpid() or not same_helper_process(guardian,linux_process_identity(os.getpid()))):
            raise ValueError('helper lifetime observer requires its original assigned JSON guardian')
        self.root=Path(root)
        if self.root!=self.root.resolve(strict=True):raise ValueError('helper lifetime observer journal is not canonical')
        private_directory(self.root)
        self.deadline_text=deadline;self.deadline=timestamp(deadline)
        self.guardian,self.launcher=load_json(json_bytes(guardian)),load_json(json_bytes(launcher))
        self.process=self.identity=self.ready=self.completed=None;self.failure=None
        self.started=self.finish_sent=False;self.readers={};self.buffer=bytearray();self.captured=0;self.stderr_bytes=0
        self.eventual=False;self.waited=False

    def _fail(self,reason):
        if self.failure is None:self.failure=reason

    def _remaining(self):
        return max(0,(self.deadline-utc_now()).total_seconds())

    def _record_refusal(self,value):
        fields={'schema','state','error_type','error','retained','resources_unproven','pending','failure_site'}
        if (not isinstance(value,dict) or set(value)!=fields or type(value['schema']) is not int or value['schema']!=1
                or not isinstance(value['state'],str) or value['state'] not in {'refused','timeout'}
                or not isinstance(value['error_type'],str) or value['error_type'] not in
                   {'ValueError','TypeError','KeyError','NameError','AttributeError','OSError','FileNotFoundError',
                    'ProcessLookupError','PermissionError','TimeoutError','RuntimeError','OverflowError','RecursionError'}
                or value['error']!='helper observer original lifetime is unproven'
                or type(value['retained']) is not bool or value['resources_unproven'] is not True
                or not isinstance(value['pending'],list) or len(value['pending'])>3):return
        site=value['failure_site']
        if (not isinstance(site,dict) or set(site)!={'function','line'} or not isinstance(site['function'],str)
                or re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}',site['function']) is None
                or type(site['line']) is not int or not 1<=site['line']<=100000):return
        path=self.root/f'{self.kind}-observer-refusal.json'
        if not path.exists() and not path.is_symlink():
            atomic_json(path,{'schema':1,'state':value['state'],'error_type':value['error_type'],'failure_site':site})

    def _frame(self,value):
        self._record_refusal(value)
        if self.failure is not None:
            if value=={'schema':1,'state':'eventual','original_handles_terminal':True}:self.eventual=True
            return
        if self.ready is None:
            if not self._ready_frame(value):
                self._fail('observer-ready-invalid');return
            self.ready=value
        elif self.completed is not None:
            self._fail('observer-extra-frame')
        elif not self.finish_sent or not self._completed_frame(value):
            self._fail('observer-retirement-invalid')
        else:self.completed=value

    def poll(self,wait=0):
        if not self.readers:
            if wait:time.sleep(wait)
            return
        ready,_,_=select.select(list(self.readers),[],[],wait)
        for stream in ready:
            try:data=os.read(stream.fileno(),65536)
            except BlockingIOError:continue
            if not data:
                self.readers.pop(stream);stream.close();continue
            if self.readers[stream]=='stderr':
                self.stderr_bytes+=len(data);self._fail('observer-stderr');continue
            self.captured+=len(data)
            if self.captured>131072:self._fail('observer-output-limit')
            if self.failure is not None:
                # Eventual completion can be read after the immutable failure;
                # never retain arbitrary or oversized later native bytes.
                if len(data)>65536:continue
            self.buffer.extend(data)
            while b'\n' in self.buffer:
                frame,_,rest=self.buffer.partition(b'\n');self.buffer=bytearray(rest)
                try:
                    if len(frame)>65536:raise ValueError('oversized observer frame')
                    self._frame(load_json(bytes(frame)))
                except (ValueError,TypeError,RecursionError):self._fail('observer-frame-invalid')
            if len(self.buffer)>65536:self.buffer.clear();self._fail('observer-frame-limit')

    def _write(self,data):
        pending=memoryview(data)
        while pending and self._remaining()>0 and self.process.poll() is None and self.failure is None:
            self.poll()
            if self.failure is not None:break
            if not select.select([],[self.process.stdin],[],min(0.05,self._remaining()))[1]:continue
            try:count=os.write(self.process.stdin.fileno(),pending)
            except BlockingIOError:continue
            except BrokenPipeError:break
            if count<=0:break
            pending=pending[count:]
        if pending:self._fail('observer-input-incomplete')
        return not pending

    def start(self):
        if self.started:raise ValueError('helper lifetime observer cannot be launched twice')
        self.started=True
        if (self.root/f'{self.kind}-observer-launch.json').exists() or (self.root/f'{self.kind}-observer-launch.json').is_symlink():
            raise ValueError('helper lifetime observer journal already has an original launch')
        if self._remaining()<1:raise ValueError('helper lifetime observer deadline passed before launch')
        python=administrator_python();sudo=str(root_path(Path('/usr/bin/sudo').resolve(strict=True)))
        if Path(sudo).name!='sudo':raise ValueError('helper lifetime observer requires protected native sudo')
        source=self._source()
        self.process=subprocess.Popen([sudo,'-n',python,'-I','-S','-B','-c',source],cwd=self.root,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','LANG':'C','TZ':'UTC'},stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,close_fds=True)
        self.identity={'pid':self.process.pid,'signature':None,'signature_tz':'UTC'}
        for stream in (self.process.stdin,self.process.stdout,self.process.stderr):os.set_blocking(stream.fileno(),False)
        self.readers={self.process.stdout:'stdout',self.process.stderr:'stderr'}
        self.identity['signature']=process_identity(self.process.pid,'UTC')
        request=self._request()
        atomic_json(self.root/f'{self.kind}-observer-launch.json',{'schema':1,'process':self.identity,'deadline':self.deadline_text,
                    'source_sha256':hashlib.sha256(source.encode()).hexdigest(),'request':request})
        if not self.identity['signature']:self._fail('observer-birth-unavailable')
        if self.failure is None:self._write((json.dumps({'schema':1,'request':request,'deadline':self.deadline_text},allow_nan=False)+'\n').encode())
        until=time.monotonic()+min(10,self._remaining())
        while self.ready is None and self.failure is None and time.monotonic()<until:
            self.poll(min(0.05,max(0,until-time.monotonic())))
            if self.process.poll() is not None and not self.readers:break
        if self.ready is None:self._fail('observer-ready-unavailable')
        if self.failure is not None:
            self.process.stdin.close();raise ValueError('helper lifetime observer did not admit original readiness')
        return self.ready

    def finish(self,*,caller_reaped,output_eof):
        if self.finish_sent:raise ValueError('helper lifetime observer finish cannot be repeated')
        if caller_reaped is not True or output_eof is not True:
            raise ValueError('helper lifetime observer finish requires original caller reaping and pipe EOF')
        self.finish_sent=True
        if self.process is None or self.ready is None or self.failure is not None or self._remaining()<=0:
            self._fail('observer-finish-unavailable');return False
        self._write(b'{"schema":1,"action":"finish"}\n');self.process.stdin.close()
        while self.failure is None and self._remaining()>0:
            self.poll(min(0.05,self._remaining()))
            if self.process.poll() is not None and not self.readers:break
        if not self.valid():self._fail('observer-completion-unconfirmed')
        return self.valid()

    def valid(self):
        return (self.failure is None and self.completed is not None and not self.readers and not self.buffer
                and self.process is not None and self.process.poll()==0)

    def observation(self):
        valid=self.valid()
        return {'schema':1,'valid':valid,'ready':self.ready,'retirement':self.completed['observation'] if valid else None,
                'process':self.identity,'error':self.failure,'resources_unproven':not valid}

    def active(self):
        return [self.identity] if self.process is not None and (self.process.poll() is None or self.readers) else []

    def wait(self):
        if self.process is None or self.waited:return
        if not self.process.stdin.closed:self.process.stdin.close()
        while self.process.poll() is None or self.readers:self.poll(0.05)
        self.process.wait()
        self.waited=True
        atomic_json(self.root/f'{self.kind}-observer-eventual.json',{'schema':1,'process':self.identity,
                    'exit':self.process.returncode,'eventual_handles_terminal':self.eventual})
