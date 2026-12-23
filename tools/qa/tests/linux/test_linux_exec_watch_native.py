"""Assigned Linux controls for allow-only execution events and watch retirement."""

from datetime import timedelta
import inspect
import json
import os
from pathlib import Path
import platform
import shutil
import tempfile
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.worker import LocalTransport
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import execute, utc_now, utc_text
from lurker_lab.suites.linux.linux_exec_watch import linux_exec_watch_source
from lurker_lab.suites.linux.linux_guard import administrator_python, guard_owner, root_directory


CONTROL = r'''
import errno,fcntl,hashlib,os,pathlib,pwd,select,shutil,stat,subprocess,sys,time
owner=guard_owner(load_json(sys.stdin.buffer.read(16385)))
assert int(os.environ['SUDO_UID'])==owner['uid']
uid=owner['uid'];gid=pwd.getpwuid(uid).pw_gid
original=pathlib.Path('/usr/bin/true').resolve(strict=True)
root_path(original.parent,True)
info=original.lstat()
assert stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o022
assert 0<info.st_size<=64*1024**2
digest=hashlib.sha256(original.read_bytes()).hexdigest()
base=root_directory('/srv/build/lurker/protected/lab/exec-watch-controls',0o755)
prefix=base/owner['token'];assert not prefix.exists();prefix.mkdir(mode=0o755);prefix.chmod(0o755)
path=prefix/'true';shutil.copyfile(original,path);path.chmod(0o755)
root_path(path);assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
children=[];watch=None
def child():
 process=subprocess.Popen([sys.executable,'-I','-S','-B','-c',
    'import os,sys\nif sys.stdin.buffer.read(1)!=b"X":os._exit(125)\nos.execv(sys.argv[1],[sys.argv[1]])',str(path)],
    stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,user=uid,group=gid,extra_groups=[])
 children.append(process)
 return process
def advance(process,callback):
 process.stdin.write(b'X');process.stdin.close();deadline=time.monotonic()+5
 while process.poll() is None:
  if time.monotonic()>deadline:raise ValueError('native execution control deadline')
  if select.select([watch.group],[],[],0.05)[0]:watch.poll(callback)
 assert process.returncode==0
def closed(fd):
 try:fcntl.fcntl(fd,fcntl.F_GETFD)
 except OSError as error:return error.errno==errno.EBADF
 return False
try:
 watch=LinuxExecWatch(path,digest);seen=[]
 for _ in range(2):
  process=child()
  def observe(pid):
   assert pid==process.pid
   seen.append(pid)
  advance(process,observe)
 assert len(seen)==2 and len(set(seen))==2
 group,image=watch.group,watch.image
 retired=watch.close();assert retired=={'schema':1,'events':2,'allowed':2,'mark_removed':True,'queue_empty':True,'file_unchanged':True}
 assert closed(group) and closed(image)
 post=subprocess.Popen([str(path)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       user=uid,group=gid,extra_groups=[]);children.append(post);assert post.wait(timeout=5)==0
 watch=LinuxExecWatch(path,digest);process=child()
 def refused(pid):raise ValueError('fixed control callback refusal')
 try:advance(process,refused)
 except ValueError:pass
 else:raise ValueError('callback refusal was hidden')
 assert process.wait(timeout=5)==0 and watch.failure=='execution-event-unproven' and watch.allowed==1
 group,image=watch.group,watch.image
 try:watch.close()
 except ValueError:pass
 else:raise ValueError('failed watch cannot prove completion')
 assert closed(group) and closed(image)
 assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
 print(json.dumps({'schema':1,'status':'PASS','execution_controls':2,'distinct_original_pids':True,
  'retirement':retired,'callback_failure_permitted_execution':True,'callback_failure_cannot_pass':True,
  'all_descriptors_closed':True,'raw_arguments_read':False},sort_keys=True))
finally:
 if watch is not None and watch.group is not None:
  try:watch.close()
  except (OSError,ValueError):pass
 for process in children:
  if process.stdin is not None and not process.stdin.closed:process.stdin.close()
  process.wait(timeout=10)
 assert hashlib.sha256(root_path(path).read_bytes()).hexdigest()==digest
 path.unlink();prefix.rmdir()
'''


@unittest.skipUnless(platform.system() == 'Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned Linux VM is required')
class NativeLinuxExecWatchControls(unittest.TestCase):
    def test_permission_events_are_bound_allowed_and_retired_even_after_callback_failure(self):
        identity = Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.system, identity.uid), ('Linux', os.getuid()))
        operation = 'exec-watch-native-' + uuid.uuid4().hex
        lock = HostLock(LocalTransport(), identity, uuid.uuid4().hex, operation)
        self.assertIsNone(lock.inspect())
        owner = lock.acquire()
        # Preserve failed or uncertain control work and its original lock.
        directory = Path(tempfile.mkdtemp(prefix=operation))
        source = 'import json\n' + '\n'.join(inspect.getsource(value) for value in
                  (unique_object, reject_constant, load_json, guard_owner, root_directory)) + '\n' + linux_exec_watch_source() + '\n' + CONTROL
        result = execute([identity.sudo, '-n', administrator_python(), '-I', '-S', '-B', '-c', source],
                         directory, {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'},
                         directory / 'execution', 30, utc_text(utc_now() + timedelta(seconds=60)), json_bytes(owner))
        self.assertFalse(result['retained'], 'original execution control must remain retained for reconciliation')
        self.assertEqual(result['exit'], 0, Path(result['log']).read_text(errors='replace'))
        value = json.loads(Path(result['log']).read_bytes())
        self.assertEqual(value['status'], 'PASS')
        self.assertTrue(value['all_descriptors_closed'] and value['callback_failure_cannot_pass'])
        lock.release()
        self.assertIsNone(lock.inspect())
        shutil.rmtree(directory)
