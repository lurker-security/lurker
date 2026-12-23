"""Native two-root-process retirement controls; no installed product is executed."""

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
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.linux.linux_guard import administrator_python,root_directory,save_record
from lurker_lab.suites.linux.linux_helper_retirement import administrator_helper_absence_source
from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source
from lurker_lab.suites.linux.linux_lease_watch import LinuxLeaseWatch
from lurker_lab.common.checks.native_probe import native_query


def root_workflow_control_source():
    return lease_primitives_source()+'\n'+inspect.getsource(root_directory)+'\n'+inspect.getsource(save_record)+r'''
import os,time
child=None;gate_read=gate_write=None;completed=False
try:
 raw=sys.stdin.buffer.readline(16385);request=load_json(raw)
 if len(raw)>16384 or set(request)!={'schema','lock'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid two-role control request')
 owner=guard_owner(request['lock']);journal=root_directory('/srv/build/lurker/protected/lab/helper-retirement-controls/'+owner['token'])
 workflow=linux_process_identity(os.getpid())
 save_record(journal/'intent.json',{'schema':1,'scope':'native-two-root-process-control','lock':owner,'workflow':workflow})
 gate_read,gate_write=os.pipe();child=os.fork()
 if child==0:
  os.close(gate_write)
  try:os.read(gate_read,1)
  finally:os.close(gate_read)
  os._exit(0)
 os.close(gate_read);gate_read=None
 original=linux_process_identity(child);roles={'workflow':workflow,'lease':original}
 save_record(journal/'processes.json',roles)
 print(json.dumps({'schema':1,'state':'live','processes':roles,'product_qualification':False}),flush=True)
 if sys.stdin.buffer.readline(33)!=b'exit-lease\n':raise ValueError('missing original lease EOF request')
 os.close(gate_write);gate_write=None
 while linux_process_stat(child)['state']!='Z':time.sleep(0.001)
 print(json.dumps({'schema':1,'state':'lease-zombie'}),flush=True)
 if sys.stdin.buffer.readline(33)!=b'reap-lease\n':raise ValueError('missing original lease reap request')
 observed,status=os.waitpid(child,0)
 if observed!=child or os.waitstatus_to_exitcode(status)!=0:raise ValueError('original lease child failed')
 child=None;print(json.dumps({'schema':1,'state':'lease-reaped'}),flush=True)
 if sys.stdin.buffer.readline(33)!=b'finish\n':raise ValueError('missing original workflow completion request')
 guard_owner(owner);result={'schema':1,'state':'completed','scope':'native-two-root-process-control','processes':roles,'product_qualification':False}
 save_record(journal/'completion.json',result);print(json.dumps(result),flush=True);completed=True
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__}),flush=True)
finally:
 if gate_read is not None:os.close(gate_read)
 if gate_write is not None:os.close(gate_write)
 if child is not None:os.waitpid(child,0)
raise SystemExit(0 if completed else 1)
'''


class FrozenHelperRetirementNativeControl(unittest.TestCase):
    def test_root_workflow_uses_only_frozen_stdlib_with_normal_eof_and_reaping(self):
        source=root_workflow_control_source();compile(source,'<native-helper-retirement-control>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('from lurker_lab','import lurker_lab','subprocess','os.kill','pidfd_send_signal','ctypes.CDLL'):
            self.assertNotIn(forbidden,source)


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned disposable Linux VM is required')
class NativeHelperRetirementControl(unittest.TestCase):
    def test_live_zombie_reaped_lease_and_natural_workflow_exit_have_independent_absence(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        journal=Path.cwd()/('helper-retirement-control-'+uuid.uuid4().hex);journal.mkdir(mode=0o700)
        counter=0;process=None;watches={};retired=False;claim=None
        def command(argv):
            nonlocal counter
            counter+=1;value=native_query(journal,'read-'+str(counter),argv,timeout=30,limit=1024*1024)
            return value['exit'],Path(value['stdout']['path']).read_bytes(),Path(value['stderr']['path']).read_bytes()
        class Transport:
            def run(self,argv):
                from types import SimpleNamespace
                code,out,err=command(argv)
                if code:raise RuntimeError('native helper retirement lock operation failed')
                return SimpleNamespace(returncode=code,stdout=out,stderr=err)
        lock=HostLock(Transport(),identity,uuid.uuid4().hex,'helper-retirement-native-'+uuid.uuid4().hex)
        owner=lock.acquire();atomic_json(journal/'owner.json',owner)
        def receive():
            deadline=time.monotonic()+30;data=bytearray()
            while not data.endswith(b'\n'):
                remaining=deadline-time.monotonic()
                if remaining<=0 or not select.select([process.stdout],[],[],remaining)[0]:
                    raise TimeoutError('original native workflow observation timed out')
                block=os.read(process.stdout.fileno(),1)
                if not block:raise ValueError('original native workflow closed its output')
                data.extend(block)
                if len(data)>16384:raise ValueError('native workflow control response exceeds its byte bound')
            return json.loads(data)
        def query(label):
            request={'schema':1,'lock':owner,'guardian':watches['workflow'].watcher,
                     'processes':{role:watch.original for role,watch in watches.items()}}
            path=journal/(label+'-request.json');atomic_json(path,request)
            code,out,err=command(['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-helper-retirement',str(path),
                                 identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',administrator_helper_absence_source()])
            self.assertEqual((code,err),(0,b''));value=json.loads(out);atomic_json(journal/(label+'.json'),value)
            return {role:entry['original_absent'] for role,entry in value['processes'].items()}
        try:
            argv=[identity.sudo,'-n',administrator_python(),'-I','-S','-B','-c',root_workflow_control_source()]
            atomic_json(journal/'intent.json',{'schema':1,'scope':'native-two-root-process-control','argv':argv,'lock':owner})
            process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                        env={'HOME':str(journal),'TMPDIR':str(journal),'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','TZ':'UTC'},
                        cwd=journal,start_new_session=True)
            atomic_json(journal/'process.json',{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'})
            process.stdin.write(json.dumps({'schema':1,'lock':owner},sort_keys=True,allow_nan=False).encode()+b'\n');process.stdin.flush()
            claim=receive();self.assertEqual(claim['state'],'live');self.assertFalse(claim['product_qualification'])
            atomic_json(journal/'claim.json',claim)
            for role,original in claim['processes'].items():watches[role]=LinuxLeaseWatch(original)
            self.assertTrue(all(watch.active() for watch in watches.values()))
            self.assertEqual(query('live-observation'),{'workflow':False,'lease':False})
            process.stdin.write(b'exit-lease\n');process.stdin.flush();self.assertEqual(receive()['state'],'lease-zombie')
            watches['lease'].wait();self.assertTrue(watches['workflow'].active())
            self.assertEqual(query('zombie-observation'),{'workflow':False,'lease':False})
            process.stdin.write(b'reap-lease\n');process.stdin.flush();self.assertEqual(receive()['state'],'lease-reaped')
            self.assertEqual(query('lease-reaped-observation'),{'workflow':False,'lease':True})
            process.stdin.write(b'finish\n');process.stdin.close();completion=receive()
            self.assertEqual(completion['state'],'completed');atomic_json(journal/'supervisor-completion.json',completion)
            self.assertEqual(process.wait(timeout=30),0);self.assertEqual(process.stderr.read(4097),b'')
            for watch in watches.values():watch.wait()
            self.assertEqual(query('both-absent-observation'),{'workflow':True,'lease':True})
            lock.release();self.assertIsNone(lock.inspect());retired=True
        finally:
            if process is not None:
                if not process.stdin.closed:process.stdin.close()
                code=process.wait()
                atomic_json(journal/'supervisor-terminal.json',{'schema':1,'exit':code,
                            'stdout_tail':process.stdout.read(16385).decode('utf-8','replace'),
                            'stderr_tail':process.stderr.read(4097).decode('utf-8','replace')})
                process.stdout.close();process.stderr.close()
            for watch in watches.values():watch.wait()
            atomic_json(journal/('completion.json' if retired else 'retained.json'),
                        {'schema':1,'scope':'native-two-root-process-control','state':'clean' if retired else 'retained',
                         'lock':owner,'claim':claim,'retired':retired,'product_qualification':False})
        self.assertTrue(retired)
