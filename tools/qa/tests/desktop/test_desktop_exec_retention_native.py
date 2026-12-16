"""An original live helper keeps its native observer after first refusal."""

from datetime import timedelta
import hashlib
import inspect
import json
import os
from pathlib import Path
import platform
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import json_bytes, read_json, reject_constant, unique_object
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.worker import LocalTransport
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import execute, utc_now, utc_text
from lurker_lab.suites.desktop.desktop_exec import DesktopExecClient
from lurker_lab.suites.linux.linux_guard import administrator_python, guard_owner, root_directory, root_path
from lurker_lab.suites.linux.linux_process_identity import linux_process_stat
from interfaces.test_helper_exec_observer_native import FIXTURE


CONTROL = r'''
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 2) return 64;
    if (!strcmp(argv[1], "capabilities")) return 0;
    if (strcmp(argv[1], "wait")) return 64;
    if (puts("ready") < 0 || fflush(stdout)) return 1;
    while (getchar() != EOF) {}
    return ferror(stdin) ? 1 : 0;
}
'''
APPLICATION = '''import subprocess,sys
if sys.stdin.buffer.readline()!=b'start\\n':raise SystemExit(64)
child=subprocess.Popen([sys.argv[1],'wait'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
if child.stdout.readline()!=b'ready\\n':raise SystemExit(65)
sys.stdout.buffer.write(b'ready\\n');sys.stdout.buffer.flush()
sys.stdin.buffer.read();child.stdin.close();child.stdout.close();raise SystemExit(child.wait())
'''


@unittest.skipUnless(platform.system() == 'Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned Linux VM is required')
class NativeDesktopExecRetention(unittest.TestCase):
    def test_refusal_retains_original_pidfd_until_helper_eof_and_absence(self):
        identity = Identity(**read_json(os.environ['LURKER_LAB_ISOLATION_HOST']))
        self.assertEqual(identity.uid, os.getuid())
        lock = HostLock(LocalTransport(), identity, uuid.uuid4().hex, 'desktop-exec-retention-' + uuid.uuid4().hex)
        self.assertIsNone(lock.inspect())
        owner = lock.acquire()
        directory = Path(tempfile.mkdtemp(prefix='desktop-exec-retention-'))
        native_source, binary = directory / 'control.c', directory / 'control'
        native_source.write_text(CONTROL)
        compiler = shutil.which('cc')
        self.assertIsNotNone(compiler)
        compiled = subprocess.run([compiler, '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', str(native_source), '-o', str(binary)], capture_output=True)
        self.assertEqual(compiled.returncode, 0, compiled.stderr.decode(errors='replace'))
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        # Root copies this exact caller-owned test ELF, but never executes it.
        # The fixture and both controls execute as the assigned login user.
        fixture_body = FIXTURE.replace("original=pathlib.Path('/usr/bin/true').resolve(strict=True);root_path(original.parent,True);info=original.lstat()",
            "original=pathlib.Path(" + repr(str(binary)) + ").resolve(strict=True);info=original.lstat();assert hashlib.sha256(original.read_bytes()).hexdigest()==" + repr(digest))
        fixture_body = fixture_body.replace('info.st_uid==info.st_gid==0', "info.st_uid==owner['uid']")
        source = 'import json\n' + '\n'.join(inspect.getsource(value) for value in
                    (unique_object, reject_constant, load_json, root_path, root_directory, guard_owner)) + '\n' + fixture_body
        deadline = utc_text(utc_now() + timedelta(seconds=120))
        def fixture(action, **extra):
            value = execute([identity.sudo, '-n', administrator_python(), '-I', '-S', '-B', '-c', source],
                            directory, {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, directory / action, 30, deadline,
                            json_bytes({'action': action, 'owner': owner, **extra}))
            self.assertFalse(value['retained'])
            self.assertEqual(value['exit'], 0, Path(value['log']).read_text(errors='replace'))
            return json.loads(Path(value['log']).read_bytes())
        helper = fixture('prepare')
        app = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', APPLICATION, helper['path']],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        client = DesktopExecClient(owner, app, helper['sha256'], directory / 'observation', deadline, helper_path=helper['path'])
        try:
            client.start();client.control('before');client.begin();client.phase('create')
            app.stdin.write(b'start\n');app.stdin.flush()
            self.assertTrue(select.select([app.stdout], [], [], 10)[0])
            self.assertEqual(os.read(app.stdout.fileno(), 16), b'ready\n')
            observer = client.ready['observer']
            client.process.stdin.close()
            limit = time.monotonic() + 5
            while client.failure is None and time.monotonic() < limit:
                client._pump(0.05)
            refusal = read_json(client.root / 'refused.json')
            self.assertFalse(refusal['resources_closed'])
            self.assertEqual(len(refusal['pending']), 1)
            pending = refusal['pending'][0]
            time.sleep(0.1)
            self.assertIsNone(client.process.poll())
            current = linux_process_stat(observer['pid'])
            self.assertEqual(current['start_ticks'], observer['start_ticks'])
            self.assertEqual(linux_process_stat(pending['pid'])['start_ticks'], pending['original_start_ticks'])
            held = []
            probe = '''import json,pathlib,sys
pid=int(sys.argv[1]);target=int(sys.argv[2]);found=[]
for path in pathlib.Path('/proc',str(pid),'fdinfo').iterdir():
 try:lines=path.read_text().splitlines()
 except FileNotFoundError:continue
 if any(line.split()==['Pid:',str(target)] for line in lines):found.append(path.name)
print(json.dumps(found))
'''
            held = json.loads(subprocess.check_output([identity.sudo, '-n', administrator_python(), '-I', '-S', '-B', '-c', probe,
                                                       str(observer['pid']), str(pending['pid'])]))
            self.assertEqual(len(held), 1)
        finally:
            app.stdin.close()
            self.assertEqual(app.wait(timeout=10), 0)
            app.stdout.close()
            client.wait()
        self.assertEqual(client.process.returncode, 1)
        self.assertIsNone(client.completed)
        self.assertIsNotNone(client.failure)
        self.assertFalse(Path('/proc', str(pending['pid'])).exists())
        self.assertTrue(fixture('remove', sha256=helper['sha256'])['removed'])
        lock.release()
        self.assertIsNone(lock.inspect())
        shutil.rmtree(directory)
