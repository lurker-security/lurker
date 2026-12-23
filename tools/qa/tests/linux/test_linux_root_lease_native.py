"""Real root workflow/source/peer controls, independent of installed Lurker roles."""

import inspect
import json
import os
from pathlib import Path
import platform
import select
import subprocess
import time
import unittest
import uuid

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.lock import HostLock
from lurker_lab.common.scratch import qa_workspace
from lurker_lab.common.records import atomic_json,sha256_file
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.storage.encrypted_control import encrypted_control_unreferenced
from lurker_lab.suites.linux.linux_guard import administrator_python,root_directory,save_record
from lurker_lab.suites.linux.linux_helper_retirement import administrator_helper_absence_source
from lurker_lab.suites.linux.linux_helper_source import linux_source_loop_candidates
from lurker_lab.suites.linux.linux_lease_admission import trusted_process_executable
from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source
from lurker_lab.suites.linux.linux_lease_watch import LinuxLeaseWatch,linux_pidfd_witness
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_process_ancestry import linux_original_ancestry
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.suites.linux.linux_observer_handles import linux_root_observer_witness
from lurker_lab.common.checks.native_probe import native_query
from linux.test_linux_lease_native import native_lease_endpoint,native_lease_holder_source,native_lease_retirement_source


def native_root_workflow_source():
    source=lease_primitives_source()+'\n'+'\n'.join(inspect.getsource(function) for function in
                    (administrator_python,root_directory,save_record,encrypted_control_unreferenced,native_lease_endpoint))
    source+='\nHOLDER_SOURCE='+repr(native_lease_holder_source(root_client=True))+'\n'
    return source+r'''
import array,os,socket,struct
from pathlib import Path
child=source_fd=None;connection=server=None;owned_directory=None;pipe_fds=[];retired=False
try:
 raw=sys.stdin.buffer.readline(16385);request=load_json(raw)
 if len(raw)>16384 or set(request)!={'schema','lock','image','expected_image'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native root workflow request')
 owner=guard_owner(request['lock']);original=linux_process_identity(os.getpid());python=administrator_python()
 journal=root_directory('/srv/build/lurker/protected/lab/root-lease-controls/'+owner['token'])
 parent=open_mount_directory(str(Path(request['image']).parent))
 try:source_fd=os.open(Path(request['image']).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
 finally:os.close(parent)
 source=storage_source_record(os.fstat(source_fd))
 if source!=request['expected_image'] or source['uid']!=owner['uid'] or source['mode']!=0o100600 or source['links']!=1 or source['bytes']!=536870912:raise ValueError('native root workflow has a foreign source')
 endpoint=native_lease_endpoint(0,owner['token'])
 scratch=root_directory(endpoint.parent.parent)
 if scratch.stat().st_mode!=0o40700:raise ValueError('Unsafe temporary directory')
 directory=endpoint.parent;directory.mkdir(mode=0o700);owned_directory=directory
 server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);server.settimeout(30);server.bind(str(endpoint));server.listen(1)
 save_record(journal/'intent.json',{'schema':1,'scope':'native-root-source-lease-control','lock':owner,'client':original,'image':request['image'],'source':source,'endpoint':str(endpoint),'product_qualification':False})
 incoming,send=os.pipe();receive,outgoing=os.pipe();errors,error_out=os.pipe();pipe_fds=[incoming,send,receive,outgoing,errors,error_out]
 child=os.fork()
 if child==0:
  try:
   os.dup2(incoming,0);os.dup2(outgoing,1);os.dup2(error_out,2)
   os.execve(python,[python,'-I','-S','-B','-c',HOLDER_SOURCE],dict(os.environ))
  except BaseException:os._exit(127)
 for fd in (incoming,outgoing,error_out):os.close(fd);pipe_fds.remove(fd)
 packet=json.dumps(request|{'socket':str(endpoint)},sort_keys=True,allow_nan=False).encode();pending=memoryview(packet)
 while pending:
  count=os.write(send,pending)
  if count<=0:raise ValueError('native root source control input did not advance')
  pending=pending[count:]
 os.close(send);pipe_fds.remove(send)
 connection,address=server.accept();connection.settimeout(30)
 peer=struct.unpack('=iii',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
 if peer[1]!=0 or peer[0]!=child:raise ValueError('native root lease is not the original root child')
 if connection.sendmsg([b'LLC1'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[source_fd]))])!=4:raise ValueError('native root source handoff was incomplete')
 def read_exact(size):
  data=bytearray()
  while len(data)<size:
   block=connection.recv(size-len(data))
   if not block:raise ValueError('native root child closed its original control')
   data.extend(block)
  return bytes(data)
 length=struct.unpack('>I',read_exact(4))[0]
 if length>16384:raise ValueError('native root claim exceeds its byte bound')
 claim=load_json(read_exact(length));claim.update(client=original,endpoint=str(endpoint),product_qualification=False)
 if claim['process']['pid']!=child or claim['process']['ppid']!=original['pid']:raise ValueError('native root lease changed its original parent')
 save_record(journal/'claim.json',claim);print(json.dumps(claim,sort_keys=True),flush=True)
 if sys.stdin.buffer.readline(33)!=b'release\n':raise ValueError('native root workflow lacks its ordinary release request')
 connection.close();connection=None;os.close(source_fd);source_fd=None
 observed,status=os.waitpid(child,0)
 if observed!=child or os.waitstatus_to_exitcode(status)!=0:raise ValueError('native root lease did not complete successfully')
 child=None;completion=load_json(os.read(receive,16385));stderr=os.read(errors,4097)
 if completion.get('state')!='released' or stderr:raise ValueError('native root lease has an invalid completion')
 absence=linux_original_process_absence(claim['process'])
 if not absence['original_absent']:raise ValueError('original root lease remains present')
 release=encrypted_control_unreferenced({'source':source})
 server.close();server=None;endpoint.unlink();directory.rmdir();owned_directory=None;guard_owner(owner)
 result={'schema':1,'scope':'native-root-source-lease-control','state':'released','client':original,'helper':claim['process'],'helper_absence':absence,'holder_completion':completion,'source':source,'source_release':release,'endpoint_absent':True,'product_qualification':False}
 save_record(journal/'completion.json',result);print(json.dumps(result,sort_keys=True),flush=True);retired=True
except BaseException as error:
 print(json.dumps({'schema':1,'state':'retained','error_type':type(error).__name__}),flush=True)
finally:
 if connection is not None:connection.close()
 if source_fd is not None:os.close(source_fd)
 if server is not None:server.close()
 for fd in pipe_fds:os.close(fd)
 if child is not None:os.waitpid(child,0)
raise SystemExit(0 if retired else 1)
'''


def native_root_lease_observer_source():
    return lease_primitives_source()+'\n'+'\n'.join(inspect.getsource(function) for function in
                (trusted_process_executable,linux_pidfd_witness,linux_original_ancestry,linux_source_loop_candidates,
                 linux_root_observer_witness))+r'''
import os
owned={}
try:
 raw=sys.stdin.buffer.read(32769);request=load_json(raw)
 if len(raw)>32768 or set(request)!={'schema','lock','image','expected_image','client','helper','executable','guardian','watcher'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native root lease observation')
 owner=guard_owner(request['lock']);client=request['client'];helper=request['helper'];guardian=request['guardian'];watcher=request['watcher']
 if client['uids']!=[0]*4 or helper['uids']!=[0]*4 or guardian['uids']!=[owner['uid']]*4 or helper['ppid']!=client['pid'] or watcher['process']!=guardian or watcher['client_fd']==watcher['helper_fd']:raise ValueError('native root lease has a different process role')
 ancestry=linux_original_ancestry(client,guardian,owner['uid'])
 admitted={role:trusted_process_executable(original['pid'],request['executable']['path'],request['executable']['sha256']) for role,original in (('client',client),('helper',helper))}
 if admitted['client']!=admitted['helper']:raise ValueError('native root control executes different system interpreter inodes')
 candidates=linux_source_loop_candidates(helper,request['expected_image'])
 if len(candidates)!=1:raise ValueError('native root lease has no unique original source descriptor loop candidate')
 observation={name:request[name] for name in ('schema','lock','image','expected_image')};observation['loop']=candidates[0];loop=observe_linux_loop(observation)
 proof=linux_lease_source_peer(client,helper,request['expected_image'],loop)
 witnesses={role:linux_pidfd_witness(guardian,watcher[role+'_fd'],original) for role,original in (('client',client),('helper',helper))}
 observer_handles={}
 for role,original,uid in (('client',client,0),('helper',helper,0),('guardian',guardian,owner['uid'])):
  owned[role]=os.pidfd_open(original['pid'],0);observer_handles[role]=linux_root_observer_witness(owned[role],original,uid)
 refusals={}
 for role,descriptor,original,uid in (('different-target',owned['client'],helper,0),('different-birth',owned['helper'],helper|{'start_ticks':helper['start_ticks']+1},0),('wrong-uid',owned['helper'],helper,owner['uid'])):
  try:linux_root_observer_witness(descriptor,original,uid)
  except ValueError:refusals[role]=True
  else:raise ValueError('root observer accepted a foreign process handle role')
 if observe_linux_loop(observation)!=loop:raise ValueError('native root loop changed during admission')
 guard_owner(owner);print(json.dumps({'schema':1,'scope':'native-root-source-lease-control','product_qualification':False,'proof':proof,'loop_candidates':candidates,'ancestry':ancestry,'executable':admitted,'watcher':witnesses,'observer_handles':observer_handles,'observer_handle_refusals':refusals},sort_keys=True))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__},sort_keys=True));raise SystemExit(1)
finally:
 for descriptor in owned.values():os.close(descriptor)
'''


class FrozenNativeRootLeasePrograms(unittest.TestCase):
    def test_root_workflow_and_observer_use_frozen_stdlib_without_product_or_signal_hooks(self):
        for source in (native_root_workflow_source(),native_root_lease_observer_source()):
            compile(source,'<native-root-lease-control>','exec');self.assertLess(len(source.encode()),128*1024)
            for forbidden in ('from lurker_lab','import lurker_lab','subprocess','ctypes.CDLL','os.kill','pidfd_send_signal'):
                self.assertNotIn(forbidden,source)


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativeRootSourceLeaseControl(unittest.TestCase):
    def test_root_workflow_source_peer_and_both_original_process_handles_retire_naturally(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        journal=qa_workspace()/('root-lease-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;process=None;watches={};retired=False;claim=None
        def command(argv):
            nonlocal counter
            counter+=1;value=native_query(journal,'read-'+str(counter),argv,timeout=30,limit=1024*1024)
            return value['exit'],Path(value['stdout']['path']).read_bytes(),Path(value['stderr']['path']).read_bytes()
        class Transport:
            def run(self,argv):
                from types import SimpleNamespace
                code,out,err=command(argv)
                if code:raise RuntimeError('native root lease lock failed')
                return SimpleNamespace(returncode=code,stdout=out,stderr=err)
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,'root-lease-native-'+uuid.uuid4().hex)
        owner=lock.acquire();atomic_json(journal/'owner.json',owner)
        image=journal/'image';fd=os.open(image,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);os.ftruncate(fd,536870912)
        source=storage_source_record(os.fstat(fd));os.close(fd)
        def receive():
            deadline=time.monotonic()+30;data=bytearray()
            while not data.endswith(b'\n'):
                remaining=deadline-time.monotonic()
                if remaining<=0 or not select.select([process.stdout],[],[],remaining)[0]:raise TimeoutError('original root workflow observation timed out')
                block=os.read(process.stdout.fileno(),1)
                if not block:raise ValueError('original root workflow closed its output')
                data.extend(block)
                if len(data)>16384:raise ValueError('native root response exceeds its byte bound')
            return json.loads(data)
        def query(program,request):
            path=journal/('request-'+str(counter+1)+'.json');atomic_json(path,request)
            code,out,err=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-root-lease',str(path),
                                 identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',program])
            self.assertEqual(err,b'');return code,json.loads(out)
        try:
            argv=[identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',native_root_workflow_source()]
            atomic_json(journal/'intent.json',{'schema':1,'scope':'native-root-source-lease-control','argv':argv,'lock':owner,'source':source})
            process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    env={'HOME':str(journal),'TMPDIR':str(journal),'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','TZ':'UTC'},cwd=journal,start_new_session=True)
            atomic_json(journal/'process.json',{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'})
            packet=json.dumps({'schema':1,'lock':owner,'image':str(image),'expected_image':source},sort_keys=True,allow_nan=False).encode()+b'\n'
            process.stdin.write(packet);process.stdin.flush()
            claim=receive();self.assertEqual(claim['scope'],'native-loop-lease-control');self.assertFalse(claim['product_qualification']);atomic_json(journal/'claim.json',claim)
            for role,original in (('client',claim['client']),('helper',claim['process'])):watches[role]=LinuxLeaseWatch(original)
            guardian=linux_process_identity(os.getpid())
            request={name:value for name,value in claim['observation'].items() if name!='loop'}|{'client':claim['client'],'helper':claim['process'],'guardian':guardian,
                    'executable':{'path':administrator_python(),'sha256':sha256_file(administrator_python())},
                    'watcher':{'process':guardian,'client_fd':watches['client'].fd,'helper_fd':watches['helper'].fd}}
            code,proof=query(native_root_lease_observer_source(),request);self.assertEqual(code,0,proof)
            for role,watch in watches.items():watch.bind(proof['watcher'][role]);self.assertTrue(watch.active()[0]['witness_bound'])
            self.assertEqual((proof['proof']['client']['uids'],proof['proof']['helper']['uids']),([0]*4,[0]*4))
            self.assertEqual(proof['loop_candidates'],[claim['observation']['loop']])
            self.assertEqual(proof['observer_handle_refusals'],{'different-target':True,'different-birth':True,'wrong-uid':True})
            for role,uid in (('client',0),('helper',0),('guardian',os.getuid())):
                witness=proof['observer_handles'][role]
                self.assertEqual(witness['expected_uid'],uid);self.assertEqual(witness['observer']['uids'],[0]*4)
                self.assertEqual(witness['pid'],request[role]['pid'])
            self.assertEqual(proof['proof']['control']['client']['uid'],0);self.assertEqual(proof['proof']['source'],source)
            self.assertFalse(proof['product_qualification']);atomic_json(journal/'proof.json',proof)
            for changed in ({'client':request['client']|{'start_ticks':request['client']['start_ticks']+1}},
                            {'helper':request['helper']|{'start_ticks':request['helper']['start_ticks']+1}},
                            {'expected_image':source|{'inode':source['inode']+1}},
                            {'watcher':request['watcher']|{'helper_fd':watches['client'].fd}},
                            {'loop':claim['observation']['loop']}):
                code,value=query(native_root_lease_observer_source(),request|changed);self.assertEqual((code,value['state']),(1,'refused'))
            process.stdin.write(b'release\n');process.stdin.close();completion=receive();self.assertEqual(completion['state'],'released')
            atomic_json(journal/'supervisor-completion.json',completion);self.assertEqual(process.wait(timeout=30),0);self.assertEqual(process.stderr.read(4097),b'')
            for watch in watches.values():watch.wait()
            code,absence=query(administrator_helper_absence_source(),{'schema':1,'lock':owner,'guardian':guardian,
                             'processes':{'workflow':claim['client'],'lease':claim['process']}})
            self.assertEqual(code,0,absence);self.assertTrue(all(value['original_absent'] for value in absence['processes'].values()));atomic_json(journal/'absence.json',absence)
            code,release=query(native_lease_retirement_source(),{'schema':1,'lock':owner,'image':str(image),'source':source,'helper':claim['process']})
            self.assertEqual((code,release['state']),(0,'released'));atomic_json(journal/'release.json',release)
            image.unlink();lock.release();self.assertIsNone(lock.inspect());retired=True
        finally:
            if process is not None:
                if not process.stdin.closed:process.stdin.close()
                code=process.wait();atomic_json(journal/'supervisor-terminal.json',{'schema':1,'exit':code,'stdout_tail':process.stdout.read(16385).decode('utf-8','replace'),'stderr_tail':process.stderr.read(4097).decode('utf-8','replace')})
                process.stdout.close();process.stderr.close()
            for watch in watches.values():watch.wait()
            atomic_json(journal/('completion.json' if retired else 'retained.json'),{'schema':1,'scope':'native-root-source-lease-control','state':'clean' if retired else 'retained','lock':owner,'claim':claim,'source':source,'image':str(image),'retired':retired,'product_qualification':False})
        self.assertTrue(retired)
