from lurker_lab.common.scratch import scratch_root
from datetime import timedelta
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.file_crypto.gpg_agent import GnuPGAgentScope
from lurker_lab.suites.file_crypto.gpg_agent_paths import admit_socket


AGENT = r'''import os,pathlib,socket,sys
args=sys.argv[1:];home=pathlib.Path(args[args.index('--homedir')+1]);path=home/'S.gpg-agent'
server=socket.socket(socket.AF_UNIX);server.bind(str(path));path.chmod(0o600);server.listen(2);server.settimeout(3)
pid=os.fork()
if pid:
 server.close();command=args[args.index('--daemon')+1:];os.execv(command[0],command)
try:
 os.write(2,b'PRIVATE-AGENT-OUTPUT-CONTROL-439172\n')
 done=False
 while not done:
  with server.accept()[0] as client:
   client.settimeout(2);client.sendall(b'OK protocol fixture\n')
   with client.makefile('rb') as incoming:
    while line:=incoming.readline():
     with (home.parent/'commands').open('ab') as observed:observed.write(line)
     if line==b'GETINFO pid\n':client.sendall(b'D '+str(os.getpid()).encode()+b'\nOK\n')
     elif line==b'KILLAGENT\n':client.sendall(b'OK closing connection\n');done=True;break
     else:raise RuntimeError('unexpected fixture request')
except TimeoutError:pass
finally:
 server.close();path.unlink(missing_ok=True)
os._exit(0)
'''


class GnuPGAgentScopeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='ll-as-', dir=scratch_root())).resolve()
        self.scopes = []
        self.addCleanup(self.finish)
        self.agent = self.root / 'agent'
        self.agent.write_text('#!' + sys.executable + '\n' + AGENT)
        self.agent.chmod(0o700)
        archive = self.root / 'tools.zip'
        packaged = package_tools(archive)
        self.inputs = SimpleNamespace(tools={'python': sys.executable}, tools_archive=archive, tools_sha256=packaged['sha256'])

    def start(self, name, *, require_ready=True, accepted_agent_exits=(0,)):
        root = self.root / name
        root.mkdir(mode=0o700)
        home = root / 'keyring'
        home.mkdir(mode=0o700)
        namespace = admit_socket(home, home / 'S.gpg-agent')
        scope = GnuPGAgentScope(root / 'scope', self.inputs, self.agent, namespace,
            {'HOME': str(root), 'PATH': '/usr/bin:/bin'}, round_deadline=utc_text(utc_now()+timedelta(seconds=60)), close_seconds=1,
            accepted_agent_exits=accepted_agent_exits)
        self.scopes.append(scope)
        stage = read_json(scope.root / 'startup-stage.json') if (scope.root / 'startup-stage.json').exists() else None
        if require_ready:
            self.assertTrue(scope.ready['ready'], (str(root), scope.ready, stage))
        return scope

    def finish(self):
        terminal = True
        for scope in self.scopes:
            if scope.process.poll() is None:
                scope.close()
                try:
                    scope.process.wait(timeout=6)
                except Exception:
                    terminal = False
            terminal = terminal and scope.process.poll() is not None
        if terminal:
            shutil.rmtree(self.root)

    def test_command_mode_proves_the_native_child_and_normal_exit_without_persisting_agent_output(self):
        scope = self.start('alice')
        self.assertNotEqual(scope.ready['agent']['pid'], scope.supervisor['pid'])
        self.assertTrue(scope.live())
        result = scope.close()
        self.assertTrue(result['clean'], result)
        self.assertEqual(result['agent_exit'], 0)
        self.assertFalse(scope.live())
        self.assertTrue(scope.close()['clean'])
        self.assertEqual((self.root / 'alice/commands').read_bytes().splitlines().count(b'KILLAGENT'), 1)
        for path in scope.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'PRIVATE-AGENT-OUTPUT-CONTROL-439172', path.read_bytes())

    def test_launcher_waits_for_a_birth_time_when_netbsd_ps_reports_a_placeholder(self):
        observations = []

        def observe(pid, timezone):
            signature = process_identity(pid, timezone) if observations else '-'
            observations.append(signature)
            return signature

        with patch('lurker_lab.suites.file_crypto.gpg_agent_scope.process_identity', side_effect=observe):
            scope = self.start('alice')

        self.assertEqual(observations[0], '-')
        self.assertGreaterEqual(len(observations), 2)
        self.assertEqual(read_json(scope.root / 'launcher.json'), scope.ready['supervisor'])
        self.assertTrue(scope.close()['clean'])

    def test_closing_one_fixture_does_not_close_another_agent(self):
        first, second = self.start('alice'), self.start('bob')
        self.assertNotEqual(first.ready['agent']['pid'], second.ready['agent']['pid'])
        self.assertTrue(first.close()['clean'])
        self.assertTrue(second.live())
        self.assertTrue(second.close()['clean'])

    def test_changed_caller_identity_cannot_request_shutdown(self):
        scope = self.start('alice')
        original = dict(scope.namespace['directory_id'])
        scope.namespace['directory_id']['inode'] = 0
        self.assertFalse(scope.close()['clean'])
        self.assertNotIn(b'KILLAGENT', (self.root / 'alice/commands').read_bytes())
        scope.namespace['directory_id'].update(original)
        self.assertTrue(scope.close()['clean'])

    def test_early_agent_exit_ends_the_supervisor_without_a_close_request(self):
        scope = self.start('early')
        self.assertEqual(scope.process.wait(timeout=6), 1)
        self.assertEqual(read_json(scope.root / 'agent-exit.json')['agent'], scope.ready['agent'])
        result = scope.close()
        self.assertFalse(result['clean'])
        self.assertEqual(result['problem'], 'agent-exited-before-close-request')
        self.assertFalse((scope.root / 'close.request.json').exists())
        self.assertNotIn(b'KILLAGENT', (self.root / 'early/commands').read_bytes())

    def test_wrong_close_token_is_terminal_and_never_reissues_killagent(self):
        scope = self.start('alice')
        atomic_json(scope.root / 'close.request.json', {'schema': 1, 'intent_sha256': '0'*64})
        result = scope.close()
        self.assertFalse(result['clean'])
        frozen = (scope.root / 'close.result.json').read_bytes()
        self.assertFalse(scope.close()['clean'])
        self.assertEqual((scope.root / 'close.result.json').read_bytes(), frozen)
        scope.process.wait(timeout=6)
        self.assertEqual(read_json(scope.root / 'agent-exit.json')['exit'], 0)
        self.assertNotIn(b'KILLAGENT', (self.root / 'alice/commands').read_bytes())

    def test_a_retained_product_operation_prevents_agent_shutdown(self):
        scope = self.start('alice')
        self.assertFalse(scope.close(case=SimpleNamespace(retained=[{'kind': 'process'}]))['clean'])
        self.assertFalse((scope.root / 'close.request.json').exists())
        self.assertTrue(scope.live())
        self.assertTrue(scope.close()['clean'])

    def test_a_reported_pid_that_is_not_the_native_child_has_no_close_authority(self):
        self.agent.write_text('#!' + sys.executable + '\n' + AGENT.replace('str(os.getpid())', 'str(os.getpid() + 100000)'))
        scope = self.start('alice', require_ready=False)
        self.assertFalse(scope.ready['ready'])
        self.assertEqual(scope.ready['error_class'], 'ChildProcessError')
        self.assertFalse(scope.close()['clean'])
        self.assertFalse((scope.root / 'close.request.json').exists())
        self.assertNotIn(b'KILLAGENT', (self.root / 'alice/commands').read_bytes())
        scope.process.wait(timeout=6)
        self.assertEqual(read_json(scope.root / 'unresolved-child-exit.json')['exit'], 0)

    def test_native_error_history_exit_requires_a_policy_frozen_before_launch(self):
        self.agent.write_text(self.agent.read_text().replace('os._exit(0)', 'os._exit(2)'))
        strict = self.start('strict')
        result = strict.close()
        self.assertFalse(result['clean'])
        self.assertEqual(result['agent_exit'], 2)
        self.assertTrue(result['acknowledged'])
        self.assertEqual(strict.process.wait(timeout=3), 1)
        admitted = self.start('admitted', accepted_agent_exits=(0, 2))
        self.assertEqual(admitted.intent['accepted_agent_exits'], [0, 2])
        result = admitted.close()
        self.assertTrue(result['clean'])
        self.assertEqual(result['agent_exit'], 2)
        self.assertEqual(admitted.process.returncode, 0)

    def test_an_exit_outside_the_frozen_native_policy_never_proves_clean_shutdown(self):
        self.agent.write_text(self.agent.read_text().replace('os._exit(0)', 'os._exit(3)'))
        scope = self.start('outside-policy', accepted_agent_exits=(0, 2))
        result = scope.close()
        self.assertFalse(result['clean'])
        self.assertEqual(result['agent_exit'], 3)
        self.assertEqual(scope.process.wait(timeout=3), 1)
