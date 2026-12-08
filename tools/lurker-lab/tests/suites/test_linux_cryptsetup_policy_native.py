"""Real native cryptsetup prompt/options controls; never execute installed Lurker."""

import inspect
import json
import os
from pathlib import Path
import platform
import pty
import select
import termios
import time
import unittest
import uuid

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes,atomic_json,sha256_file
from lurker_lab.common.ssh import Identity
from lurker_lab.suites.encrypted_control import encrypted_control_unreferenced
from lurker_lab.suites.linux_cryptsetup_policy import cryptsetup_policy_primitives_source,native_cryptsetup_tool
from lurker_lab.suites.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux_process_identity import linux_process_identity
from lurker_lab.suites.linux_process_watch import LinuxProcessWatch,linux_process_pidfd_witness
from lurker_lab.suites.native_probe import native_query
from lurker_lab.suites.terminal_worker import WITHHELD_LOG


def native_policy_control_source(action):
    if action not in {'observe','retire'}:raise ValueError('unknown native policy control action')
    return cryptsetup_policy_primitives_source()+'\n'+inspect.getsource(linux_process_pidfd_witness)+'\n'+inspect.getsource(encrypted_control_unreferenced)+'\nACTION='+repr(action)+r'''
try:
 raw=sys.stdin.buffer.read(32769);request=load_json(raw)
 if len(raw)>32768 or set(request)!={'schema','lock','client','crypto','stage','source','phase','watcher'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native policy control request')
 owner=guard_owner(request['lock'])
 if request['client']['uids']!=[owner['uid']]*4 or request['client']['boot']!=owner['boot']:raise ValueError('foreign native policy client')
 if ACTION=='observe':
  value=linux_cryptsetup_invocation(request['client'],request['crypto'],request['stage'],request['source'],request['phase'])
  watcher=request['watcher'];value['watcher']=None
  if watcher is not None:value['watcher']=linux_process_pidfd_witness(watcher['process'],watcher['fd'],request['crypto'],request['crypto']['uids'][0])
 else:
  absence=linux_original_process_absence(request['crypto'])
  if not absence['original_absent']:raise ValueError('original crypto process remains present')
  value={'crypto_absence':absence,'release':encrypted_control_unreferenced({'source':request['source']})}
 guard_owner(owner)
 print(json.dumps({'schema':1,'scope':'native-crypto-option-control','product_qualification':False,'proof':value},sort_keys=True))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__},sort_keys=True));raise SystemExit(1)
'''


class FrozenNativePolicyControl(unittest.TestCase):
    def test_control_programs_use_only_read_only_frozen_stdlib(self):
        for action in ('observe','retire'):
            source=native_policy_control_source(action);compile(source,'<native-policy-control>','exec')
            self.assertLess(len(source.encode()),128*1024)
            for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
                self.assertNotIn(forbidden,source)


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativeCryptsetupOptionControl(unittest.TestCase):
    def test_real_interactive_format_options_are_observed_before_normal_eof_without_formatting(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        journal=Path.cwd()/('crypto-policy-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;pid=master=status=watch=None;eof=sent=False;retired=False
        def command(argv):
            nonlocal counter
            counter+=1;value=native_query(journal,'read-'+str(counter),argv,timeout=30,limit=1024*1024)
            return value['exit'],Path(value['stdout']['path']).read_bytes(),Path(value['stderr']['path']).read_bytes()
        class Transport:
            def run(self,argv):
                from types import SimpleNamespace
                code,out,err=command(argv)
                if code:raise RuntimeError('native policy control lock operation failed')
                return SimpleNamespace(returncode=code,stdout=out,stderr=err)
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,'crypto-policy-native-'+uuid.uuid4().hex)
        owner=lock.acquire();atomic_json(journal/'owner.json',owner)
        stage=journal/('.image.lurker-tmp-'+str(os.getpid())+'-1-0')
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.ftruncate(fd,536870912);source=storage_source_record(os.fstat(fd));os.close(fd)
        original_hash=sha256_file(stage);tool=native_cryptsetup_tool()
        argv=[tool['path'],'-v','--type','luks2','-c','aes-xts-plain64','-s','512','--pbkdf','argon2id',
              '--pbkdf-memory','1048576','-i','5000','--use-urandom','--batch-mode','--verify-passphrase','luksFormat',str(stage)]
        atomic_json(journal/'intent.json',{'schema':1,'scope':'native-crypto-option-control','argv':argv,'source':source,'credential':'none'})
        def read(wait):
            nonlocal eof
            if eof or not select.select([master],[],[],wait)[0]:return b''
            try:data=os.read(master,65536)
            except OSError as error:
                import errno
                if error.errno!=errno.EIO:raise
                data=b''
            if not data:eof=True
            return data
        def query(request,action='observe'):
            path=journal/('request-'+str(counter+1)+'.json');atomic_json(path,request)
            code,out,err=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-policy-read',str(path),
                                 identity.sudo,'-n',native_os_python,'-I','-S','-B','-c',native_policy_control_source(action)])
            self.assertEqual(err,b'');return code,json.loads(out)
        from lurker_lab.suites.linux_guard import administrator_python
        native_os_python=administrator_python()
        try:
            pid,master=pty.fork()
            if pid==0:
                try:os.execve(argv[0],argv,{'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':str(journal),'TMPDIR':str(journal),'LC_ALL':'C','LANG':'C','TZ':'UTC'})
                except BaseException:os._exit(127)
            atomic_json(journal/'crypto-process.json',{'pid':pid,'signature':process_identity(pid,'UTC'),'signature_tz':'UTC'})
            transcript=bytearray();deadline=time.monotonic()+15;prompt=b'Enter passphrase for '+os.fsencode(stage)+b':'
            while prompt not in transcript and time.monotonic()<deadline:
                transcript.extend(read(0.05));self.assertLessEqual(len(transcript),16384)
                child,observed=os.waitpid(pid,os.WNOHANG)
                if child:status=observed;break
            self.assertIn(prompt,transcript,'native private passphrase prompt was not observed')
            flags=termios.tcgetattr(master)
            self.assertFalse(flags[3]&(termios.ECHO|termios.ECHONL));self.assertTrue(flags[3]&termios.ICANON)
            request={'schema':1,'lock':owner,'client':linux_process_identity(os.getpid()),'crypto':linux_process_identity(pid),
                     'stage':str(stage),'source':source,'phase':'format','watcher':None}
            code,value=query(request);self.assertEqual(code,0,value);self.assertTrue(value['proof']['invocation_policy_proven'])
            self.assertFalse(value['proof']['format_completion_proven']);atomic_json(journal/'policy-proof.json',value)
            watch=LinuxProcessWatch(request['crypto'],os.getuid());request['watcher']=watch.request()
            code,value=query(request);self.assertEqual(code,0,value);watch.bind(value['proof']['watcher'])
            self.assertTrue(watch.active()[0]['witness_bound']);atomic_json(journal/'process-handle-proof.json',value)
            for change in ({'crypto':request['crypto']|{'start_ticks':request['crypto']['start_ticks']+1}},
                           {'source':source|{'inode':source['inode']+1}}, {'phase':'initialize'},
                           {'watcher':watch.request()|{'fd':master}}):
                code,refusal=query(request|change);self.assertEqual((code,refusal['state']),(1,'refused'))
            os.write(master,flags[6][termios.VEOF]);sent=True
            while status is None or not eof:
                read(0.05)
                if status is None:
                    child,observed=os.waitpid(pid,os.WNOHANG)
                    if child:status=observed
            self.assertNotEqual(os.waitstatus_to_exitcode(status),0)
            watch.wait();self.assertEqual(watch.active(),[])
            self.assertEqual(storage_source_record(stage.lstat()),source);self.assertEqual(sha256_file(stage),original_hash)
            code,value=query(request,'retire');self.assertEqual(code,0,value);atomic_json(journal/'release.json',value)
            stage.unlink();lock.release();self.assertIsNone(lock.inspect());retired=True
        finally:
            if master is not None:
                if status is None and not sent:
                    flags=termios.tcgetattr(master)
                    if flags[3]&termios.ICANON:os.write(master,flags[6][termios.VEOF])
                while status is None or not eof:
                    read(0.05)
                    if status is None:
                        child,observed=os.waitpid(pid,os.WNOHANG)
                        if child:status=observed
                os.close(master)
            if watch is not None:watch.wait()
            atomic_bytes(journal/'terminal.log',WITHHELD_LOG)
            atomic_json(journal/('completion.json' if retired else 'retained.json'),
                        {'schema':1,'scope':'native-crypto-option-control','state':'clean' if retired else 'retained',
                         'lock':owner,'source':source,'stage':str(stage),'retired':retired,'product_qualification':False,
                         'credentials_supplied':0,'source_unchanged':retired,'exit':os.waitstatus_to_exitcode(status) if status is not None else None})
        self.assertTrue(retired)
