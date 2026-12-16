"""Native execution observation controls; no installed desktop acceptance credit."""

import ast
from datetime import timedelta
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
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.worker import LocalTransport
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import execute, utc_now, utc_text
from lurker_lab.suites.desktop.desktop_exec import DesktopAppendExecClient, DesktopExecActivity, DesktopExecClient
from lurker_lab.suites.linux.linux_guard import administrator_python, guard_owner, root_directory, root_path
from interfaces.test_helper_exec_observer_native import FIXTURE


APPLICATION = '''import subprocess,sys
for command in sys.stdin.buffer:
 if command!=b'run\\n':raise SystemExit(64)
 code=subprocess.run([sys.argv[1],'capabilities'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode
 sys.stdout.buffer.write(str(code).encode()+b'\\n');sys.stdout.buffer.flush()
'''


class DesktopExecSourceControls(unittest.TestCase):
    def test_append_observer_source_admits_only_the_two_desktop_actions(self):
        client = DesktopAppendExecClient.__new__(DesktopAppendExecClient)
        client.helper_path = '/usr/lib/lurker/bin/lurker-helper'
        program = ast.parse(client._source())
        program.body.pop()  # Leave the privileged stdin entry point uncalled.
        namespace = {}
        exec(compile(program, '<observer>', 'exec'), namespace)
        activity = namespace['DesktopAppendExecActivity'](None, None, None, None, None)
        with self.assertRaises(ValueError):
            activity.advance('create')
        activity.advance('open-append')
        with self.assertRaises(ValueError):
            activity.advance('close-append')
        activity.phases[0]['executions'] = 1
        activity.advance('close-append')
        with self.assertRaises(ValueError):
            activity.advance('open-verify')
        self.assertEqual(tuple(row['name'] for row in activity.phases), client.activity.PHASES)


@unittest.skipUnless(platform.system() == 'Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned Linux VM is required')
class NativeDesktopExecControls(unittest.TestCase):
    def test_application_phases_foreign_execution_and_missing_action_preserve_original_handles(self):
        identity = Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid, identity.system), (os.getuid(), 'Linux'))
        lock = HostLock(LocalTransport(), identity, uuid.uuid4().hex, 'desktop-exec-native-' + uuid.uuid4().hex)
        self.assertIsNone(lock.inspect())
        owner = lock.acquire()
        directory = Path(tempfile.mkdtemp(prefix='desktop-exec-native-'))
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
        for mode in ('normal', 'foreign', 'missing'):
            application = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', APPLICATION, helper['path']],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            client = DesktopExecClient(owner, application, helper['sha256'], directory / mode, deadline, helper_path=helper['path'])
            try:
                client.start()
                client.control('before')
                client.begin()
                if mode == 'normal':
                    for phase in DesktopExecActivity.PHASES:
                        client.phase(phase)
                        application.stdin.write(b'run\n');application.stdin.flush()
                        self.assertTrue(select.select([application.stdout], [], [], 10)[0])
                        self.assertEqual(os.read(application.stdout.fileno(), 16), b'0\n')
                    application.stdin.close()
                    self.assertEqual(application.wait(timeout=10), 0)
                    client.control('after')
                    value = client.finish()
                    self.assertEqual((value['retirement']['events'], value['retirement']['allowed']), (9, 9))
                    self.assertEqual([item['executions'] for item in value['activity']['phases']], [1] * 7)
                    self.assertTrue(value['activity']['original_processes_absent'])
                else:
                    client.phase('create')
                    if mode == 'foreign':
                        extra = subprocess.Popen([helper['path'], 'capabilities'], stdin=subprocess.DEVNULL,
                                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        self.assertEqual(extra.wait(timeout=10), 0)
                        with self.assertRaises(ValueError):
                            client.phase('open-write')
                    else:
                        with self.assertRaises(ValueError):
                            client.phase('open-write')
                    self.assertIsNone(client.completed)
                    self.assertIsNotNone(client.failure)
            finally:
                if not application.stdin.closed:
                    application.stdin.close()
                client.wait()
                self.assertEqual(application.wait(timeout=10), 0)
                application.stdout.close()
            self.assertEqual(client.process.returncode, 0 if mode == 'normal' else 1)
            self.assertFalse(client.readers)
            self.assertTrue(all(record['process'].poll() == 0 and not record['readers'] for record in client.controls.values()))
        self.assertTrue(fixture('remove', sha256=helper['sha256'])['removed'])
        lock.release()
        self.assertIsNone(lock.inspect())
        shutil.rmtree(directory)
