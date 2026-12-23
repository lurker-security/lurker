"""Real owned autoclear lease and kernel peer join; no installed-product qualification."""

import array
import inspect
import json
import os
from pathlib import Path
import platform
import socket
import struct
import subprocess
import unittest
import uuid

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.lock import HostLock
from lurker_lab.common.scratch import qa_workspace
from lurker_lab.common.records import atomic_json,json_bytes,sha256_file
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.storage.encrypted_control import encrypted_control_unreferenced
from lurker_lab.suites.linux.linux_guard import administrator_python,root_directory,save_record
from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source
from lurker_lab.suites.linux.linux_lease_admission import trusted_process_executable
from lurker_lab.suites.linux.linux_lease_watch import LinuxLeaseWatch,linux_pidfd_witness
from lurker_lab.suites.linux.linux_lease_retirement import administrator_lease_absence_source
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.common.checks.native_probe import native_query


def native_lease_endpoint(uid, token):
    parent = 'protected/tmp' if uid == 0 else 'workspace/test'
    return Path('/srv/build/lurker') / parent / f'lab-lease-{uid}-{token}' / 'control.sock'


def native_lease_holder_source(*,root_client=False):
    if type(root_client) is not bool:raise ValueError('native lease control requires an explicit caller or root client role')
    source=lease_primitives_source()+'\n'+inspect.getsource(root_directory)+'\n'+inspect.getsource(save_record)
    source+='\n'+inspect.getsource(native_lease_endpoint)+'\nROOT_CLIENT='+repr(root_client)+'\n'
    return source+r'''
import array,errno,fcntl,os,socket,struct
from pathlib import Path
source_fd=loop_fd=None;connection=None;journal=None;result={'schema':1,'scope':'native-loop-lease-control','product_qualification':False,'state':'retained'}
try:
 raw=sys.stdin.buffer.read(16385);request=load_json(raw)
 if len(raw)>16384 or set(request)!={'schema','lock','image','expected_image','socket'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native lease control')
 owner=guard_owner(request['lock']);client_uid=0 if ROOT_CLIENT else owner['uid']
 expected=str(native_lease_endpoint(client_uid,owner['token']))
 if request['socket']!=expected:raise ValueError('native lease control socket differs from original owner')
 directory=open_mount_directory(str(Path(expected).parent))
 try:
  info=os.fstat(directory)
  if info.st_uid!=client_uid or info.st_mode!=0o40700:raise ValueError('native lease control socket parent is not private')
 finally:os.close(directory)
 journal=root_directory('/srv/build/lurker/protected/lab/lease-controls/'+owner['token'])
 original=linux_process_identity(os.getpid());save_record(journal/'process.json',original)
 save_record(journal/'intent.json',{'schema':1,'scope':'native-loop-lease-control','lock':owner,'image':request['image'],'source':request['expected_image'],'process':original})
 connection=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);connection.settimeout(15);connection.connect(expected)
 peer=struct.unpack('=iii',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
 if peer[1]!=client_uid:raise ValueError('native lease control has a foreign client UID')
 body,controls,flags,address=connection.recvmsg(4,socket.CMSG_SPACE(array.array('i').itemsize),socket.MSG_CMSG_CLOEXEC)
 descriptors=[]
 for level,kind,data in controls:
  if level!=socket.SOL_SOCKET or kind!=socket.SCM_RIGHTS:raise ValueError('unexpected native source ancillary data')
  values=array.array('i');values.frombytes(data);descriptors.extend(values)
 if len(descriptors)!=1 or body!=b'LLC1' or flags&(socket.MSG_CTRUNC|socket.MSG_TRUNC):
  for descriptor in descriptors:os.close(descriptor)
  raise ValueError('native lease control requires one complete source descriptor')
 source_fd=descriptors[0];source=storage_source_record(os.fstat(source_fd))
 if source!=request['expected_image'] or source['uid']!=owner['uid'] or source['mode']!=0o100600 or source['links']!=1 or source['bytes']!=536870912:raise ValueError('native lease source changed')
 fcntl.flock(source_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
 backing=os.open('/proc/self/fd/'+str(source_fd),os.O_RDWR|os.O_NONBLOCK|os.O_CLOEXEC)
 try:
  if storage_source_record(os.fstat(backing))!=source:raise ValueError('native lease backing differs from original source')
  controller=os.open('/dev/loop-control',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
  try:
   for attempt in range(32):
    number=fcntl.ioctl(controller,0x4c82);path='/dev/loop'+str(number)
    candidate=os.open(path,os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    configuration=bytearray(304);struct.pack_into('=I',configuration,0,backing);struct.pack_into('=I',configuration,60,4)
    save_record(journal/('attempt-'+str(attempt)+'.json'),{'schema':1,'loop':path,'source':source,'process':original})
    try:fcntl.ioctl(candidate,0x4c0a,configuration,True)
    except OSError as error:
     os.close(candidate)
     if error.errno==errno.EBUSY:continue
     raise
    loop_fd=candidate;break
   else:raise ValueError('native autoclear loop allocator stayed busy')
  finally:os.close(controller)
 finally:os.close(backing)
 observation={'schema':1,'lock':owner,'image':request['image'],'expected_image':source,'loop':path}
 admitted=observe_linux_loop(observation)
 if not admitted['autoclear'] or admitted['readonly']:raise ValueError('native control did not acquire its writable autoclear lease')
 claim={'schema':1,'lock':owner,'process':original,'observation':observation,'loop':admitted,'scope':'native-loop-lease-control'}
 save_record(journal/'claim.json',claim);packet=json.dumps(claim,sort_keys=True).encode()
 connection.sendall(struct.pack('>I',len(packet))+packet);connection.settimeout(None)
 if connection.recv(1)!=b'':raise ValueError('native control received unexpected application bytes')
 os.close(loop_fd);loop_fd=None;os.close(source_fd);source_fd=None
 guard_owner(owner);result.update(state='released',process=original,loop=path)
 save_record(journal/'completion.json',result)
except BaseException as error:result['error_type']=type(error).__name__
finally:
 if loop_fd is not None:os.close(loop_fd)
 if source_fd is not None:os.close(source_fd)
 if connection is not None:connection.close()
print(json.dumps(result,sort_keys=True))
raise SystemExit(0 if result['state']=='released' else 1)
'''


def native_lease_observer_source():
    return lease_primitives_source()+'\n'+inspect.getsource(trusted_process_executable)+'\n'+inspect.getsource(linux_pidfd_witness)+r'''
try:
 raw=sys.stdin.buffer.read(32769);request=load_json(raw)
 if len(raw)>32768 or set(request)!={'schema','lock','image','expected_image','loop','client','helper','helper_executable','watcher'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native lease join request')
 owner=guard_owner(request['lock'])
 if request['client']['uids']!=[owner['uid']]*4:raise ValueError('native lease control has a foreign caller')
 observation={name:request[name] for name in ('schema','lock','image','expected_image','loop')}
 loop=observe_linux_loop(observation)
 executable=trusted_process_executable(request['helper']['pid'],request['helper_executable']['path'],request['helper_executable']['sha256'])
 result=linux_lease_source_peer(request['client'],request['helper'],request['expected_image'],loop)
 result['helper_executable']=executable
 result['watcher']=linux_pidfd_witness(request['watcher']['process'],request['watcher']['fd'],request['helper'])
 if observe_linux_loop(observation)!=loop:raise ValueError('native loop changed after lease join')
 guard_owner(owner)
 print(json.dumps({'schema':1,'scope':'native-lease-join-control','product_qualification':False,'proof':result},sort_keys=True))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__},sort_keys=True));raise SystemExit(1)
'''


def native_lease_retirement_source():
    return lease_primitives_source()+'\n'+inspect.getsource(encrypted_control_unreferenced)+r'''
try:
 raw=sys.stdin.buffer.read(16385);request=load_json(raw)
 if len(raw)>16384 or set(request)!={'schema','lock','image','source','helper'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid native lease retirement')
 guard_owner(request['lock']);absence=linux_original_process_absence(request['helper'])
 if not absence['original_absent']:raise ValueError('original native helper is still present')
 release=encrypted_control_unreferenced(request)
 print(json.dumps({'schema':1,'state':'released','scope':'native-loop-lease-control','helper':absence,'release':release},sort_keys=True))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'retained','error_type':type(error).__name__},sort_keys=True));raise SystemExit(1)
'''


class FrozenNativeLeaseControlPrograms(unittest.TestCase):
    def test_lease_holder_observer_and_retirement_use_only_frozen_standard_library_sources(self):
        for program in (native_lease_holder_source(),native_lease_holder_source(root_client=True),
                        native_lease_observer_source(),native_lease_retirement_source()):
            compile(program,'<native-lease-control>','exec');self.assertLess(len(program.encode()),128*1024)
            for forbidden in ('import lurker_lab','from lurker_lab','ctypes.CDLL','os.kill','shutil.rmtree'):
                self.assertNotIn(forbidden,program)

    def test_lease_endpoints_are_private_and_fit_a_unix_socket(self):
        for uid, parent in ((0, 'protected/tmp'), (4294967294, 'workspace/test')):
            endpoint = native_lease_endpoint(uid, 'a'*32)
            self.assertEqual(endpoint.parent.parent, Path('/srv/build/lurker') / parent)
            self.assertLess(len(bytes(endpoint)), 108)

    def test_native_lease_client_role_cannot_be_an_arbitrary_uid_or_truthy_selector(self):
        for value in (0,1,1000,None,'root'):
            with self.assertRaises(ValueError):native_lease_holder_source(root_client=value)


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativeLinuxLeaseJoinControls(unittest.TestCase):
    def test_real_source_descriptor_loop_and_original_control_peer_retire_only_after_natural_eof(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        journal=qa_workspace()/('lease-join-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;uncertain=False
        def command(argv):
            nonlocal counter,uncertain
            counter+=1
            try:value=native_query(journal,'read-'+str(counter),argv,timeout=30,limit=1024*1024)
            except BaseException:
                uncertain=True;raise
            return value['exit'],Path(value['stdout']['path']).read_bytes(),Path(value['stderr']['path']).read_bytes()
        class Transport:
            def run(self,argv):
                from types import SimpleNamespace
                code,out,err=command(argv)
                if code:raise RuntimeError('native lease lock failed')
                return SimpleNamespace(returncode=code,stdout=out,stderr=err)
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,'lease-join-native-'+uuid.uuid4().hex)
        owner=lock.acquire();atomic_json(journal/'owner.json',owner)
        image=journal/'image';source_fd=os.open(image,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);os.ftruncate(source_fd,536870912)
        source=storage_source_record(os.fstat(source_fd));os.close(source_fd);source_fd=os.open(image,os.O_RDONLY|os.O_NOFOLLOW)
        endpoint=native_lease_endpoint(os.getuid(),owner['token'])
        directory=endpoint.parent;directory.mkdir(mode=0o700)
        server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);server.settimeout(30);server.bind(str(endpoint));server.listen(1)
        process=connection=watch=None;retired=False;claim=None
        def query(program,request):
            packet=journal/('request-'+str(counter+1)+'.json');atomic_json(packet,request)
            code,out,err=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-lease-read',str(packet),
                                 identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',program])
            self.assertEqual(err,b'');return code,json.loads(out)
        try:
            argv=[identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',native_lease_holder_source()]
            atomic_json(journal/'holder-intent.json',{'schema':1,'argv':argv,'scope':'native-loop-lease-control','source':source})
            process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                   env={'HOME':str(journal),'TMPDIR':str(journal),'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','LANG':'C','TZ':'UTC'},
                   cwd=journal,start_new_session=True)
            original={'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'};atomic_json(journal/'holder-process.json',original)
            uncertain=True;process.stdin.write(json_bytes({'schema':1,'lock':owner,'image':str(image),'expected_image':source,'socket':str(endpoint)}));process.stdin.close()
            connection,address=server.accept();connection.settimeout(30)
            peer=struct.unpack('=iii',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));self.assertEqual(peer[1],0)
            self.assertEqual(connection.sendmsg([b'LLC1'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[source_fd]))]),4)
            def receive(size):
                data=bytearray()
                while len(data)<size:
                    block=connection.recv(size-len(data))
                    if not block:raise ValueError('original native holder closed its control stream')
                    data.extend(block)
                return bytes(data)
            length=struct.unpack('>I',receive(4))[0];self.assertLessEqual(length,16384);claim=json.loads(receive(length))
            self.assertEqual((claim['process']['pid'],claim['process']['uids']),(peer[0],[0]*4));atomic_json(journal/'claim.json',claim)
            watch=LinuxLeaseWatch(claim['process'])
            request=claim['observation']|{'client':linux_process_identity(os.getpid()),'helper':claim['process'],
                        'helper_executable':{'path':administrator_python(),'sha256':sha256_file(administrator_python())},'watcher':watch.request()}
            code,value=query(native_lease_observer_source(),request);self.assertEqual(code,0,value)
            watch.bind(value['proof']['watcher']);self.assertTrue(watch.active()[0]['witness_bound'])
            self.assertFalse(value['product_qualification']);self.assertEqual(value['proof']['source'],source)
            self.assertEqual(value['proof']['control']['helper']['peer_inode'],value['proof']['control']['client']['socket_inode'])
            atomic_json(journal/'proof.json',value)
            absence_request={'schema':1,'lock':owner,'guardian':watch.watcher,'helper':watch.original}
            code,value=query(administrator_lease_absence_source(),absence_request)
            self.assertEqual((code,value['helper']['state'],value['helper']['original_absent']),(0,'present',False))
            for change in ({'client':request['client']|{'start_ticks':request['client']['start_ticks']+1}},
                           {'helper':claim['process']|{'start_ticks':claim['process']['start_ticks']+1}},
                           {'expected_image':source|{'inode':source['inode']+1}},
                           {'watcher':watch.request()|{'fd':source_fd}}):
                code,refusal=query(native_lease_observer_source(),request|change);self.assertEqual((code,refusal['state']),(1,'refused'))
            connection.close();connection=None;os.close(source_fd);source_fd=None
            self.assertEqual(process.wait(timeout=30),0);out=process.stdout.read(16385);err=process.stderr.read(4097)
            watch.wait();self.assertEqual(watch.active(),[])
            code,value=query(administrator_lease_absence_source(),absence_request)
            self.assertEqual((code,value['helper']['original_absent']),(0,True));atomic_json(journal/'helper-absence.json',value)
            self.assertEqual(err,b'');completion=json.loads(out);self.assertEqual(completion['state'],'released');atomic_json(journal/'holder-completion.json',completion)
            uncertain=False
            code,value=query(native_lease_retirement_source(),{'schema':1,'lock':owner,'image':str(image),'source':source,'helper':claim['process']})
            self.assertEqual((code,value['state']),(0,'released'));atomic_json(journal/'release.json',value)
            image.unlink();endpoint.unlink();server.close();directory.rmdir();lock.release();self.assertIsNone(lock.inspect());retired=True
        finally:
            if connection is not None:connection.close()
            if source_fd is not None:os.close(source_fd)
            server.close()
            if process is not None:
                if not process.stdin.closed:process.stdin.close()
                process.wait();process.stdout.close();process.stderr.close()
            if watch is not None:watch.wait()
            atomic_json(journal/('completion.json' if retired and not uncertain else 'retained.json'),
                        {'schema':1,'scope':'native-loop-lease-control','state':'clean' if retired and not uncertain else 'retained',
                         'lock':owner,'claim':claim,'retired':retired,'product_qualification':False})
        self.assertTrue(retired);self.assertFalse(uncertain)
