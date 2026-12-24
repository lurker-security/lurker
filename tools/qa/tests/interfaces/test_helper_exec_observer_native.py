"""Original caller/app/control protocol against a private root-owned OS ELF."""

from datetime import timedelta
import inspect
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.worker import LocalTransport
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import execute, utc_now, utc_text
from lurker_lab.suites.interfaces.helper_exec_client import HelperExecClient
from lurker_lab.suites.linux.linux_guard import administrator_python, guard_owner, root_directory, root_path


FIXTURE = r'''
import hashlib,pathlib,shutil,stat,sys
request=load_json(sys.stdin.buffer.read(16385));owner=guard_owner(request['owner'])
base=root_directory('/srv/build/lurker/protected/lab/exec-protocol-controls',0o755);prefix=base/owner['token'];path=prefix/'true'
if request['action']=='prepare':
 original=pathlib.Path('/usr/bin/true').resolve(strict=True);root_path(original.parent,True);info=original.lstat()
 assert stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o022 and 0<info.st_size<=64*1024**2
 assert not prefix.exists();prefix.mkdir(mode=0o755);prefix.chmod(0o755)
 shutil.copyfile(original,path);path.chmod(0o755)
 digest=hashlib.sha256(root_path(path).read_bytes()).hexdigest()
 print(json.dumps({'schema':1,'path':str(path),'sha256':digest}))
elif request['action']=='remove':
 assert list(root_path(prefix,True).iterdir())==[path]
 assert hashlib.sha256(root_path(path).read_bytes()).hexdigest()==request['sha256']
 path.unlink();prefix.rmdir();print(json.dumps({'schema':1,'removed':True}))
else:raise ValueError('unknown fixed fixture action')
'''


@unittest.skipUnless(platform.system() == 'Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned Linux VM is required')
class NativeHelperExecObserverControls(unittest.TestCase):
    def test_complete_interval_and_unexpected_execution_refusal_keep_original_resources(self):
        identity = Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid, identity.system), (os.getuid(), 'Linux'))
        lock = HostLock(LocalTransport(), identity, uuid.uuid4().hex, 'helper-exec-native-' + uuid.uuid4().hex)
        self.assertIsNone(lock.inspect())
        owner = lock.acquire()
        directory = Path(tempfile.mkdtemp(prefix='helper-exec-native-'))
        source = 'import json\n' + '\n'.join(inspect.getsource(value) for value in
                    (unique_object, reject_constant, load_json, root_path, root_directory, guard_owner)) + '\n' + FIXTURE
        deadline = utc_text(utc_now() + timedelta(seconds=120))

        def fixture(action, **extra):
            result = execute([identity.sudo, '-n', administrator_python(), '-I', '-S', '-B', '-c', source],
                             directory, {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, directory / action, 30, deadline,
                             json_bytes({'action': action, 'owner': owner, **extra}))
            self.assertFalse(result['retained'])
            self.assertEqual(result['exit'], 0, Path(result['log']).read_text(errors='replace'))
            return json.loads(Path(result['log']).read_bytes())

        helper = fixture('prepare')
        for injected in (False, True):
            application = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', 'import sys;sys.stdin.buffer.read()'],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            client = HelperExecClient(owner, application, helper['sha256'], directory / ('unexpected' if injected else 'normal'),
                                      deadline, helper_path=helper['path'])
            try:
                client.start()
                client.control('before')
                client.begin()
                if injected:
                    extra = subprocess.Popen([helper['path'], 'capabilities'], stdin=subprocess.DEVNULL,
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    self.assertEqual(extra.wait(timeout=10), 0)
                application.stdin.close()
                self.assertEqual(application.wait(timeout=10), 0)
                client.control('after')
                if injected:
                    with self.assertRaises(ValueError):
                        client.finish()
                    self.assertIsNone(client.completed)
                    self.assertIsNotNone(client.failure)
                else:
                    value = client.finish()
                    self.assertEqual((value['unexpected_executions'], value['retirement']['events']), (0, 2))
                    self.assertTrue(value['resources_closed'])
            finally:
                if not application.stdin.closed:
                    application.stdin.close()
                client.wait()
                application.wait(timeout=10)
            self.assertEqual(client.process.returncode, 1 if injected else 0)
            self.assertFalse(client.readers)
            self.assertTrue(all(record['process'].poll() == 0 and not record['readers'] for record in client.controls.values()))
        self.assertTrue(fixture('remove', sha256=helper['sha256'])['removed'])
        lock.release()
        self.assertIsNone(lock.inspect())
        shutil.rmtree(directory)
