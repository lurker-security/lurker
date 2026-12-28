"""Real root zombie/reap controls for lease absence; no installed product executes."""

import inspect
import json
import os
from pathlib import Path
import platform
import subprocess
import unittest
import uuid

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.linux.linux_guard import administrator_python,root_directory,save_record
from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source
from lurker_lab.suites.linux.linux_lease_retirement import administrator_lease_absence_source
from lurker_lab.suites.linux.linux_lease_watch import LinuxLeaseWatch
from lurker_lab.common.checks.native_probe import native_query


def root_zombie_control_source():
    return lease_primitives_source()+'\n'+inspect.getsource(root_directory)+'\n'+inspect.getsource(save_record)+r'''
import os,time
child=None;gate_read=gate_write=None;journal=None;completed=False
try:
 raw=sys.stdin.buffer.readline(16385);request=load_json(raw)
 if len(raw)>16384 or set(request)!={'schema','lock'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid zombie control request')
 owner=guard_owner(request['lock']);journal=root_directory('/srv/build/lurker/protected/lab/lease-zombie-controls/'+owner['token'])
 save_record(journal/'intent.json',{'schema':1,'scope':'native-root-zombie-control','lock':owner,'supervisor':linux_process_identity(os.getpid())})
 gate_read,gate_write=os.pipe();child=os.fork()
 if child==0:
  os.close(gate_write)
  try:os.read(gate_read,1)
  finally:os.close(gate_read)
  os._exit(0)
 os.close(gate_read);gate_read=None
 original=linux_process_identity(child);save_record(journal/'child.json',original)
 os.close(gate_write);gate_write=None
 while linux_process_stat(child)['state']!='Z':time.sleep(0.001)
 save_record(journal/'zombie.json',{'schema':1,'pid':child,'original_start_ticks':original['start_ticks'],'state':'Z'})
 print(json.dumps({'schema':1,'scope':'native-root-zombie-control','helper':original,'state':'zombie'}),flush=True)
 if sys.stdin.buffer.readline(9)!=b'reap\n':raise ValueError('original zombie control did not receive normal reap request')
 observed,status=os.waitpid(child,0)
 if observed!=child or os.waitstatus_to_exitcode(status)!=0:raise ValueError('original zombie child did not exit successfully')
 child=None;guard_owner(owner);absence=linux_original_process_absence(original)
 if not absence['original_absent']:raise ValueError('original child remains present after reaping')
 result={'schema':1,'scope':'native-root-zombie-control','state':'reaped','helper':absence,'product_qualification':False}
 save_record(journal/'completion.json',result);print(json.dumps(result),flush=True);completed=True
finally:
 if gate_read is not None:os.close(gate_read)
 if gate_write is not None:os.close(gate_write)
 if child is not None:os.waitpid(child,0)
raise SystemExit(0 if completed else 1)
'''


class FrozenRootZombieControl(unittest.TestCase):
    def test_root_control_uses_frozen_stdlib_and_normal_pipe_eof_without_signals(self):
        source=root_zombie_control_source();compile(source,'<root-zombie-control>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','pidfd_send_signal'):
            self.assertNotIn(forbidden,source)


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativeRootZombieAbsenceControl(unittest.TestCase):
    def test_kernel_terminal_root_child_remains_present_until_its_original_parent_reaps_it(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        journal=Path.cwd()/('lease-absence-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;process=watch=None;retired=False;claim=None
        def command(argv):
            nonlocal counter
            counter+=1;value=native_query(journal,'read-'+str(counter),argv,timeout=30,limit=1024*1024)
            return value['exit'],Path(value['stdout']['path']).read_bytes(),Path(value['stderr']['path']).read_bytes()
        class Transport:
            def run(self,argv):
                from types import SimpleNamespace
                code,out,err=command(argv)
                if code:raise RuntimeError('native root zombie lock operation failed')
                return SimpleNamespace(returncode=code,stdout=out,stderr=err)
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,'lease-absence-native-'+uuid.uuid4().hex)
        owner=lock.acquire();atomic_json(journal/'owner.json',owner)
        def query(request):
            path=journal/('request-'+str(counter+1)+'.json');atomic_json(path,request)
            code,out,err=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-lease-absence',str(path),
                                 identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',administrator_lease_absence_source()])
            self.assertEqual((code,err),(0,b''));return json.loads(out)
        try:
            argv=[identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',root_zombie_control_source()]
            atomic_json(journal/'intent.json',{'schema':1,'scope':'native-root-zombie-control','argv':argv,'lock':owner})
            process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       env={'HOME':str(journal),'TMPDIR':str(journal),'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','TZ':'UTC'},
                       cwd=journal,start_new_session=True)
            atomic_json(journal/'process.json',{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'})
            process.stdin.write(json.dumps({'schema':1,'lock':owner},sort_keys=True,allow_nan=False).encode()+b'\n');process.stdin.flush()
            raw=process.stdout.readline(16385);self.assertLessEqual(len(raw),16384);claim=json.loads(raw)
            self.assertEqual(claim['state'],'zombie');atomic_json(journal/'claim.json',claim)
            watch=LinuxLeaseWatch(claim['helper']);watch.wait();self.assertEqual(watch.active(),[])
            request={'schema':1,'lock':owner,'guardian':watch.watcher,'helper':watch.original}
            value=query(request);self.assertEqual((value['helper']['state'],value['helper']['original_absent']),('present',False))
            atomic_json(journal/'zombie-observation.json',value)
            process.stdin.write(b'reap\n');process.stdin.close()
            self.assertEqual(process.wait(timeout=30),0)
            completion=json.loads(process.stdout.read(16385));self.assertEqual(completion['state'],'reaped')
            self.assertEqual(process.stderr.read(4097),b'');atomic_json(journal/'supervisor-completion.json',completion)
            value=query(request);self.assertTrue(value['helper']['original_absent']);atomic_json(journal/'absence-observation.json',value)
            lock.release();self.assertIsNone(lock.inspect());retired=True
        finally:
            if process is not None:
                if not process.stdin.closed:process.stdin.close()
                code=process.wait()
                atomic_json(journal/'supervisor-terminal.json',{'schema':1,'exit':code,
                            'stdout_tail':process.stdout.read(16385).decode('utf-8','replace'),
                            'stderr_tail':process.stderr.read(4097).decode('utf-8','replace')})
                process.stdout.close();process.stderr.close()
            if watch is not None:watch.wait()
            atomic_json(journal/('completion.json' if retired else 'retained.json'),
                        {'schema':1,'scope':'native-root-zombie-control','state':'clean' if retired else 'retained',
                         'lock':owner,'claim':claim,'retired':retired,'product_qualification':False})
        self.assertTrue(retired)
