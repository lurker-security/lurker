"""Launch and observe one persistent, native GnuPG command-mode scope."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import subprocess
import time

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.commands import BUILD_ENVIRONMENT, utc_now, utc_text
from .gpg_agent_paths import verify_directories
from .gpg_agent_scope import identity
from lurker_lab.suites.schema import timestamp


_scopes = {}


class GnuPGAgentScope:
    def __init__(self, root, inputs, agent, namespace, environment, *, round_deadline, startup_seconds=10, close_seconds=10,
                 accepted_agent_exits=(0,)):
        if os.geteuid() == 0 or set(environment) - BUILD_ENVIRONMENT or not verify_directories(namespace):
            raise ValueError('native agent scope requires private login-user inputs')
        if (not Path(agent).is_absolute() or not 1 <= startup_seconds <= 30 or not 1 <= close_seconds <= 30
                or type(accepted_agent_exits) is not tuple or accepted_agent_exits not in ((0,), (0, 2))
                or any(type(value) is not int for value in accepted_agent_exits)
                or sha256_file(inputs.tools_archive) != inputs.tools_sha256):
            raise ValueError('native agent scope inputs differ from their frozen tools')
        started = utc_now()
        startup_deadline = min(started + timedelta(seconds=startup_seconds), timestamp(round_deadline))
        if startup_deadline <= started:
            raise ValueError('round deadline passed before native agent launch')
        self.root, self.namespace = Path(root), namespace
        self.root.mkdir(mode=0o700)
        self.intent = {'schema': 1, 'namespace': namespace, 'agent_path': str(agent), 'agent_sha256': sha256_file(agent),
                       'tools_sha256': inputs.tools_sha256, 'startup_seconds': startup_seconds, 'close_seconds': close_seconds,
                       'accepted_agent_exits': list(accepted_agent_exits),
                       'started': utc_text(started), 'startup_deadline': utc_text(startup_deadline)}
        self.digest = hashlib.sha256(json_bytes(self.intent)).hexdigest()
        atomic_json(self.root / 'intent.json', self.intent)
        code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.file_crypto.gpg_agent_scope import main;raise SystemExit(main())'
        argv = [str(agent), '--no-options', '--homedir', namespace['home'], '--disable-scdaemon',
                '--extra-socket', 'none', '--browser-socket', 'none', '--no-detach', '--daemon',
                inputs.tools['python'], '-c', code, str(inputs.tools_archive), str(self.root), self.digest]
        atomic_json(self.root / 'launch-intent.json', {'schema': 1, 'argv': argv, 'output': 'withheld', 'intent_sha256': self.digest})
        self.process = subprocess.Popen(argv, cwd=self.root, env=environment | {'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'},
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        start_new_session=True, close_fds=True)
        deadline = time.monotonic() + max(0, (startup_deadline - utc_now()).total_seconds())
        self.supervisor = identity(self.process.pid)
        while not self.supervisor['signature'] and self.process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
            self.supervisor = identity(self.process.pid)
        atomic_json(self.root / 'launcher.json', self.supervisor)
        _scopes[self.process.pid] = self.process
        while not (self.root / 'ready.json').exists() and time.monotonic() < deadline and self.process.poll() is None:
            time.sleep(0.02)
        self.ready = read_json(self.root / 'ready.json') if (self.root / 'ready.json').exists() else {
            'schema': 1, 'ready': False, 'intent_sha256': self.digest, 'problem': 'native-agent-startup-observation-incomplete'}
        if (self.ready.get('intent_sha256') != self.digest
                or (self.ready.get('ready') is True and self.ready.get('supervisor') != self.supervisor)):
            raise ValueError('agent scope observation differs from the original launch')
        self.ready_bytes = json_bytes(self.ready)

    def live(self):
        return (self.ready.get('ready') is True and self.process.poll() is None
                and not (self.root / 'agent-exit.json').exists()
                and identity(self.ready['agent']['pid']) == self.ready['agent'])

    def retained(self):
        values = [self.supervisor]
        if self.ready.get('ready') is True:
            values.append(self.ready['agent'])
        return [{'kind': 'gnupg-agent-scope', **value, 'operation': str(self.root), 'reason': 'ownership'} for value in values]

    def close(self, *, case=None):
        if case is not None and case.retained:
            return {'clean': False, 'problem': 'retained-native-operation', 'scope': str(self.root)}
        if self.ready.get('ready') is not True:
            return {'clean': False, 'problem': 'agent-startup-unresolved', 'scope': str(self.root)}
        if (json_bytes(read_json(self.root / 'ready.json')) != self.ready_bytes
                or (self.root / 'intent.json').read_bytes() != json_bytes(self.intent)):
            return {'clean': False, 'problem': 'agent-scope-record-changed', 'scope': str(self.root)}
        request = self.root / 'close.request.json'
        if not request.exists():
            if (self.root / 'agent-exit.json').exists():
                return {'clean': False, 'problem': 'agent-exited-before-close-request', 'scope': str(self.root)}
            if identity(self.process.pid) != self.supervisor or not verify_directories(self.namespace):
                return {'clean': False, 'problem': 'agent-scope-identity-changed', 'scope': str(self.root)}
            atomic_json(request, {'schema': 1, 'intent_sha256': self.digest})
        deadline = time.monotonic() + self.intent['close_seconds'] + 6
        while not (self.root / 'close.result.json').exists() and time.monotonic() < deadline and self.process.poll() is None:
            time.sleep(0.02)
        result = read_json(self.root / 'close.result.json') if (self.root / 'close.result.json').exists() else {
            'clean': False, 'problem': 'agent-close-observation-incomplete', 'scope': str(self.root)}
        if result.get('clean') is True:
            try:
                exit_value = self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                exit_value = None
            if (exit_value != 0 or result.get('intent_sha256') != self.digest or result.get('agent') != self.ready['agent']
                    or result.get('acknowledged') is not True or type(result.get('agent_exit')) is not int
                    or result['agent_exit'] not in self.intent['accepted_agent_exits']
                    or result.get('socket') != self.ready['socket'] or result.get('supervisor') != self.supervisor):
                return {'clean': False, 'problem': 'agent-close-terminal-identity-unresolved', 'scope': str(self.root)}
            _scopes.pop(self.process.pid, None)
        return result
