"""Native format/verify and elevated initialization admission; no installed Lurker."""

import inspect
import json
import os
from pathlib import Path
import platform
import pty
import secrets
import select
import termios
import time
import unittest
import uuid

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes,atomic_json
from lurker_lab.common.ssh import Identity
from lurker_lab.suites.encrypted_control import encrypted_control_unreferenced
from lurker_lab.suites.linux_create_retirement import administrator_create_absence_source
from lurker_lab.suites.linux_cryptsetup_policy import cryptsetup_policy_primitives_source,native_cryptsetup_tool
from lurker_lab.suites.linux_guard import administrator_python
from lurker_lab.suites.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux_luks2_profile import read_luks2_aes_profile
from lurker_lab.suites.linux_process_identity import linux_process_identity
from lurker_lab.suites.linux_process_watch import LinuxProcessWatch
from lurker_lab.suites.native_probe import native_query
from lurker_lab.suites.terminal_worker import WITHHELD_LOG


def native_create_phase_source():
    return cryptsetup_policy_primitives_source()+r'''
try:
 import os
 from pathlib import Path
 raw=sys.stdin.buffer.read(32769);request=load_json(raw)
 if len(raw)>32768 or set(request)!={'schema','lock','client','stage','source','phase','watcher','previous_format'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native phase request')
 owner=guard_owner(request['lock']);client=request['client'];phase=request['phase']
 if client['uids']!=[owner['uid']]*4 or client['boot']!=owner['boot'] or phase not in {'format','verify','initialize'}:raise ValueError('foreign native phase client')
 prior=None
 if phase=='initialize':
  prior=linux_original_process_absence(request['previous_format'])
  if not prior['original_absent']:raise ValueError('original formatter remains present')
 elif request['previous_format'] is not None:raise ValueError('unexpected previous format selector')
 tool=native_cryptsetup_tool();entries=[p for p in Path('/proc').iterdir() if p.name.isascii() and p.name.isdecimal()]
 if len(entries)>100000:raise ValueError('native phase process inventory exceeds its bound')
 matches=[]
 for entry in entries:
  try:
   if os.readlink(entry/'exe')!=tool['path']:continue
   crypto=linux_process_identity(int(entry.name))
   if crypto['uids']!=[0 if phase=='initialize' else owner['uid']]*4:continue
   try:value=linux_cryptsetup_invocation(client,crypto,request['stage'],request['source'],phase)
   except ValueError:continue
   matches.append(value)
  except (FileNotFoundError,ProcessLookupError):continue
 if len(matches)!=1:raise ValueError('native phase has no unique original crypto descendant')
 value=matches[0];watcher=request['watcher'];value['watcher']=None;value['previous_format_absence']=prior
 if watcher is not None:
  if watcher['process']['pid']!=client['pid']:raise ValueError('native control watcher is not its original caller')
  value['watcher']=linux_process_pidfd_witness(watcher['process'],watcher['fd'],value['crypto'],value['crypto']['uids'][0])
 guard_owner(owner)
 print(json.dumps({'schema':1,'scope':'native-create-phase-control','product_qualification':False,'proof':value},sort_keys=True))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__},sort_keys=True));raise SystemExit(1)
'''


def native_create_release_source():
    return cryptsetup_policy_primitives_source()+'\n'+inspect.getsource(encrypted_control_unreferenced)+r'''
try:
 import os
 from pathlib import Path
 raw=sys.stdin.buffer.read(16385);request=load_json(raw)
 if len(raw)>16384 or set(request)!={'schema','lock','source','stage'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native create release request')
 guard_owner(request['lock']);parent=open_mount_directory(str(Path(request['stage']).parent))
 try:
  if storage_source_record(os.stat(Path(request['stage']).name,dir_fd=parent,follow_symlinks=False))!=request['source']:raise ValueError('original native create source changed')
 finally:os.close(parent)
 release=encrypted_control_unreferenced({'source':request['source']});guard_owner(request['lock'])
 print(json.dumps({'schema':1,'state':'released','scope':'native-create-phase-control','release':release},sort_keys=True))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'retained','error_type':type(error).__name__},sort_keys=True));raise SystemExit(1)
'''


class NativePrivateCryptoTerminal:
    def __init__(self,journal,label,argv,secret):
        self.root=journal/label;self.root.mkdir(mode=0o700);self.secret=secret;self.status=None;self.eof=False;self.sent_eof=False
        self.transcript=bytearray();self.consumed=0
        atomic_json(self.root/'intent.json',{'schema':1,'argv':argv,'scope':'native-create-phase-control','output_policy':'withhold'})
        self.pid,self.master=pty.fork()
        if self.pid==0:
            try:os.execve(argv[0],argv,{'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':str(self.root),'TMPDIR':str(self.root),
                                     'LC_ALL':'C','LANG':'C','TZ':'UTC','TERM':'dumb'})
            except BaseException:os._exit(127)
        atomic_json(self.root/'process.json',{'pid':self.pid,'signature':process_identity(self.pid,'UTC'),'signature_tz':'UTC'})

    def read(self,wait,*,check=True):
        if self.eof or not select.select([self.master],[],[],wait)[0]:return
        try:data=os.read(self.master,65536)
        except OSError as error:
            import errno
            if error.errno!=errno.EIO:raise
            data=b''
        if not data:self.eof=True
        if check:
            self.transcript.extend(data)
            if self.secret in self.transcript:raise ValueError('native control exposed its private credential')
            if len(self.transcript)>1024*1024:raise ValueError('native control exceeded its private transcript bound')

    def prompt(self,literal):
        deadline=time.monotonic()+30
        while literal not in self.transcript[self.consumed:] and self.status is None and time.monotonic()<deadline:
            self.read(0.05);self.poll()
        position=self.transcript.find(literal,self.consumed)
        if position<0:raise ValueError('native control did not observe its declared private prompt')
        self.consumed=position+len(literal)
        if termios.tcgetattr(self.master)[3]&(termios.ECHO|termios.ECHONL):raise ValueError('native control terminal echo is enabled')

    def poll(self):
        if self.status is None:
            child,status=os.waitpid(self.pid,os.WNOHANG)
            if child:self.status=status

    def send_secret(self):
        if termios.tcgetattr(self.master)[3]&(termios.ECHO|termios.ECHONL):raise ValueError('native control echo changed before input')
        os.write(self.master,self.secret+b'\n')

    def normal_eof(self):
        self.poll()
        if self.status is None and not self.sent_eof:
            try:os.write(self.master,termios.tcgetattr(self.master)[6][termios.VEOF]);self.sent_eof=True
            except OSError as error:
                import errno
                if error.errno not in {errno.EIO,errno.ENOTTY}:raise

    def wait(self,*,check=True):
        while self.status is None or not self.eof:self.read(0.05,check=check);self.poll()
        return os.waitstatus_to_exitcode(self.status)

    def close(self):
        self.normal_eof();code=self.wait(check=False);os.close(self.master)
        atomic_bytes(self.root/'terminal.log',WITHHELD_LOG)
        atomic_json(self.root/'terminal.json',{'schema':1,'pid':self.pid,'exit':code,'terminal_eof':True,'output_policy':'withhold'})


class FrozenNativeCreatePhaseControls(unittest.TestCase):
    def test_native_phase_and_release_observers_are_read_only_frozen_stdlib(self):
        for source in (native_create_phase_source(),native_create_release_source()):
            compile(source,'<native-create-phase>','exec');self.assertLess(len(source.encode()),128*1024)
            for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','os.fork'):
                self.assertNotIn(forbidden,source)


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativeCreatePhaseControl(unittest.TestCase):
    def test_native_format_verify_and_root_initializer_handles_retire_without_opening_a_mapper(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        journal=Path.cwd()/('create-phases-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;terminals=[];watches={};retired=False
        def command(argv):
            nonlocal counter
            counter+=1;value=native_query(journal,'read-'+str(counter),argv,timeout=30,limit=1024*1024)
            return value['exit'],Path(value['stdout']['path']).read_bytes(),Path(value['stderr']['path']).read_bytes()
        class Transport:
            def run(self,argv):
                from types import SimpleNamespace
                code,out,err=command(argv)
                if code:raise RuntimeError('native create control lock operation failed')
                return SimpleNamespace(returncode=code,stdout=out,stderr=err)
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,'create-phases-native-'+uuid.uuid4().hex)
        owner=lock.acquire();atomic_json(journal/'owner.json',owner)
        stage=journal/('.image.lurker-tmp-'+str(os.getpid())+'-1-0')
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.ftruncate(fd,536870912);source=storage_source_record(os.fstat(fd));os.close(fd)
        secret=secrets.token_urlsafe(32).encode();tool=native_cryptsetup_tool();client=linux_process_identity(os.getpid())
        def query(program,request):
            path=journal/('request-'+str(counter+1)+'.json');atomic_json(path,request)
            code,out,err=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-create-read',str(path),
                                 identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',program])
            self.assertEqual(err,b'');value=json.loads(out);self.assertEqual(code,0,value);return value
        def prove(phase):
            role='initialize' if phase=='initialize' else 'format'
            request={'schema':1,'lock':owner,'client':client,'stage':str(stage),'source':source,'phase':phase,
                     'watcher':watches[role].request() if role in watches else None,
                     'previous_format':watches['format'].original if phase=='initialize' else None}
            value=query(native_create_phase_source(),request)['proof']
            if role not in watches:
                watches[role]=LinuxProcessWatch(value['crypto'],0 if phase=='initialize' else os.getuid())
                request['watcher']=watches[role].request();value=query(native_create_phase_source(),request)['proof']
            watches[role].bind(value['watcher']);self.assertTrue(watches[role].active()[0]['witness_bound'])
            atomic_json(journal/(phase+'-proof.json'),value);return value
        try:
            argv=[tool['path'],'-v','--type','luks2','-c','aes-xts-plain64','-s','512','--pbkdf','argon2id','--pbkdf-memory',
                  '1048576','-i','5000','--use-urandom','--batch-mode','--verify-passphrase','luksFormat',str(stage)]
            formatting=NativePrivateCryptoTerminal(journal,'format',argv,secret);terminals.append(formatting)
            prompt=b'Enter passphrase for '+os.fsencode(stage)+b':'
            formatting.prompt(prompt);first=prove('format');formatting.send_secret()
            formatting.prompt(b'Verify passphrase:');second=prove('verify');formatting.send_secret()
            self.assertEqual((first['crypto']['pid'],first['crypto']['start_ticks']),(second['crypto']['pid'],second['crypto']['start_ticks']))
            self.assertEqual(formatting.wait(),0);watches['format'].wait();self.assertEqual(watches['format'].active(),[])
            fd=os.open(stage,os.O_RDONLY|os.O_NOFOLLOW)
            try:profile=read_luks2_aes_profile(fd)
            finally:os.close(fd)
            self.assertEqual((profile['format'],profile['cipher'],profile['key_bits']),('luks2','aes-xts-plain64',512))
            atomic_json(journal/'profile.json',profile)
            argv=[identity.sudo,'-n',tool['path'],'open','--type','luks',str(stage),'lurker_policy_'+owner['token']]
            initializing=NativePrivateCryptoTerminal(journal,'initialize',argv,secret);terminals.append(initializing)
            initializing.prompt(prompt);value=prove('initialize');self.assertEqual(value['crypto']['uids'],[0]*4)
            self.assertTrue(value['previous_format_absence']['original_absent']);initializing.normal_eof()
            self.assertNotEqual(initializing.wait(),0);watches['initialize'].wait();self.assertEqual(watches['initialize'].active(),[])
            value=query(administrator_create_absence_source(),{'schema':1,'lock':owner,'guardian':watches['format'].watcher,
                        'processes':{role:watch.original for role,watch in watches.items()}})
            self.assertTrue(all(v['original_absent'] for v in value['processes'].values()));atomic_json(journal/'absence.json',value)
            release=query(native_create_release_source(),{'schema':1,'lock':owner,'source':source,'stage':str(stage)})
            atomic_json(journal/'release.json',release);stage.unlink();lock.release();self.assertIsNone(lock.inspect());retired=True
        finally:
            for terminal in terminals:terminal.close()
            for watch in watches.values():watch.wait()
            atomic_json(journal/('completion.json' if retired else 'retained.json'),{'schema':1,'scope':'native-create-phase-control',
                        'state':'clean' if retired else 'retained','lock':owner,'source':source,'stage':str(stage),'retired':retired,
                        'product_qualification':False,'credentials_supplied':2,'initializer_credential_supplied':False})
        self.assertTrue(retired)
