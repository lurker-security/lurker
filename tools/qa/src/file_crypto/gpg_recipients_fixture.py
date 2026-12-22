"""Separate native OpenPGP keyrings, owned agents, and private recipient files."""

import os
from pathlib import Path
import shutil
import stat
import tempfile
from urllib.parse import unquote_to_bytes

from lurker_lab.common.records import atomic_json, sha256_file
from .gpg_agent import GnuPGAgentScope
from .gpg_agent_paths import admit_socket, directory_identity, remove_empty_socket_directory
from .gpg_isolation import GnuPGIsolation
from .gpg_keyring import public_key_profile
from lurker_lab.suites.interfaces.private_cleanup import observe_tree


PRIVATE_EXEC = 'import os,sys;os.umask(0o077);os.execv(sys.argv[1],sys.argv[1:])'
PRIVATE_STDOUT = ('import os,sys;os.umask(0o077);fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);'
                  'os.dup2(fd,1);os.close(fd);os.execv(sys.argv[2],sys.argv[2:])')


class GnuPGRecipients:
    def __init__(self, case, inputs, *, accepted_agent_exits=(0,), key_type='cv25519'):
        if key_type not in {'cv25519', 'pq'}:
            raise ValueError('Unknown GnuPG recipient profile')
        self.key_type = key_type
        self.case, self.inputs = case, inputs
        self.accepted_agent_exits = accepted_agent_exits
        self.gpg = Path(inputs.tools['gpg']).resolve()
        self.agent, self.gpgconf = [self.gpg.with_name(name) for name in ('gpg-agent', 'gpgconf')]
        if os.geteuid() == 0 or any(not path.is_file() or not os.access(path, os.X_OK)
                                  for path in (self.gpg, self.agent, self.gpgconf)):
            case.block('setup', {'capability': 'private-native-gnupg-recipient-tools', 'available': False})
        self.namespaces, self.scopes, self.realms, self.profiles, self.public = {}, {}, {}, {}, {}
        self.closed = None
        self.delegated = hasattr(type(case), 'request')
        if self.delegated:
            home, self.root_id = case.request('recipient-home')
            self.root = Path(home)
            return
        # BSD agents use a socket below the home. The case's full SHA-256 work
        # path is too long for that native Unix socket, so own a short root.
        self.root = Path(tempfile.mkdtemp(prefix='ll-gr-', dir=inputs.environment.get('TMPDIR'))).resolve()
        self.root_id = directory_identity(self.root)
        atomic_json(case.work / 'gpg-recipient-fixture.json', {'schema': 1, 'path': str(self.root), 'identity': self.root_id,
                    'tools': {path.name: {'path': str(path), 'sha256': sha256_file(path)}
                              for path in (self.gpg, self.agent, self.gpgconf)}})
        (self.root / 'tmp').mkdir(mode=0o700)

    def command(self, label, argv, environment, *, output=None):
        code = PRIVATE_EXEC if output is None else PRIVATE_STDOUT
        redirect = [] if output is None else [str(output)]
        result = self.case.private_operation(label, [self.inputs.tools['python'], '-c', code, *redirect, *map(str, argv)],
                                             self.case.work, environment, self.inputs, timeout_seconds=60)
        if not result['protocol_valid'] or result['status'] != 'completed' or result['exit'] != 0:
            if self.case.retained:
                self.case.check('recipient-fixtures-ready', False, failure_reason='timeout' if result['retained'] else 'assertion')
            self.case.block('setup', {'capability': 'file.gnupg-' + self.key_type, 'fixture_operation': label,
                                    'protocol_valid': result['protocol_valid'], 'exit': result['exit']})
        return result

    def native(self, name):
        return [str(self.gpg), '--no-options', '--no-autostart', '--batch', '--no-auto-key-retrieve',
                '--auto-key-locate', 'clear', '--homedir', str(self.realms[name].home)]

    def environment(self, name):
        base = {name: value for name, value in self.inputs.environment.items() if name in {'PATH', 'USER', 'LOGNAME'}}
        return base | {'HOME': str(self.root / name), 'TMPDIR': str(self.root / 'tmp')}

    def start_agent(self, name, socket_path):
        if self.delegated:
            return self.case.request('recipient-agent', name, str(socket_path))
        if (name not in ('alice', 'bob') or name in self.scopes or self.closed is not None
                or directory_identity(self.root) != self.root_id):
            raise ValueError('Unexpected GnuPG agent grant')
        namespace = admit_socket(self.root / name / 'keyring', socket_path)
        self.namespaces[name] = namespace
        scope = GnuPGAgentScope(self.case.work / ('gpg-' + name + '-agent'), self.inputs, self.agent,
                               namespace, self.environment(name), round_deadline=self.case.plan['deadline'],
                               accepted_agent_exits=self.accepted_agent_exits)
        self.scopes[name] = scope
        return scope.ready, scope.retained() if scope.ready.get('ready') is not True else []

    def live(self):
        if self.delegated:
            return self.case.request('recipient-live')
        return len(self.scopes) == 2 and all(scope.live() for scope in self.scopes.values())

    def prepare(self):
        for name in ('alice', 'bob', 'empty'):
            user_home = self.root / name
            user_home.mkdir(mode=0o700)
            environment = self.environment(name)
            realm = GnuPGIsolation(self.case, self.inputs, environment, label='gpg-' + name)
            self.realms[name] = realm
            if name == 'empty':
                continue
            query = self.root / (name + '.socket')
            self.command(name + '-agent-path', [self.gpgconf, '--homedir', realm.home, '--list-dirs', 'agent-socket'],
                         environment, output=query)
            raw = query.read_bytes()
            if len(raw) > 1024 or raw.count(b'\n') != 1:
                raise ValueError('native agent path reply exceeds its single-path contract')
            socket_path = Path(os.fsdecode(unquote_to_bytes(raw.rstrip(b'\n'))))
            ready, retained = self.start_agent(name, socket_path)
            if ready.get('ready') is not True:
                self.case.add_evidence(name + '-agent-startup', ready)
                self.case.retained.extend(retained)
                self.case.check('recipient-fixtures-ready', False)
            generate = [*self.native(name), '--pinentry-mode', 'loopback', '--passphrase=']
            public_keys = [*self.native(name), '--with-colons', '--with-fingerprint', '--with-fingerprint', '--list-keys']
            primary = ('pqc', 'default') if self.key_type == 'pq' else ('ed25519', 'cert,sign')
            self.command(name + '-recipient-generate', [*generate, '--quick-generate-key',
                         name + ' <' + name + '@lurker.invalid>', *primary, '0'], environment)
            fingerprint = None
            if self.key_type == 'cv25519':
                listing = self.root / (name + '.primary')
                self.command(name + '-primary-profile', public_keys, environment, output=listing)
                fingerprint = public_key_profile(listing, profile='primary').get('fingerprint')
                if not fingerprint:
                    self.case.block('setup', {'capability': 'file.gnupg-ed25519', 'fixture_operation': name + '-primary-profile'})
                self.command(name + '-encryption-subkey', [*generate, '--quick-add-key', fingerprint,
                             'cv25519', 'encr', '0'], environment)
            listing = self.root / (name + '.listing')
            self.command(name + '-recipient-profile', public_keys, environment, output=listing)
            profile = public_key_profile(listing, profile=self.key_type)
            if profile.get('valid') is not True or (fingerprint and profile['fingerprint'] != fingerprint):
                self.case.block('setup', {'capability': 'file.gnupg-' + self.key_type,
                                         'fixture_operation': name + '-public-profile', 'profile': profile})
            self.profiles[name] = profile
            public = self.root / (name + '.asc')
            self.command(name + '-recipient-export', [*self.native(name), '--armor', '--output', public,
                         '--export', profile['fingerprint']], environment)
            self.public[name] = public
        return self.observation()

    def observation(self):
        private = True
        for name in ('alice', 'bob'):
            directory = self.realms[name].home / 'private-keys-v1.d'
            try:
                directory_identity(directory)
                entries = list(directory.iterdir())
                private = private and len(entries) >= 2 and all(
                    stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077 and info.st_nlink == 1
                    for info in (path.lstat() for path in entries))
            except (OSError, ValueError):
                private = False
        return {'schema': 1, 'profiles': self.profiles, 'private_keys': private,
                'distinct': self.profiles['alice']['fingerprint'] != self.profiles['bob']['fingerprint'],
                'agents_live': self.live(),
                'root_private': directory_identity(self.root) == self.root_id}

    def close(self):
        if self.closed is not None:
            return self.closed
        if self.delegated:
            self.closed, self.case.retained = self.case.request('recipient-close')
            return self.closed
        if self.case.retained:
            for scope in self.scopes.values():
                self.case.retained.extend(scope.retained())
            self.case.retained.append({'kind': 'private-fixture', 'path': str(self.root), 'reason': 'ownership'})
            self.closed = {'schema': 1, 'clean': False, 'problem': 'retained-native-operation', 'path': str(self.root)}
            return self.closed
        results = {name: scope.close() for name, scope in self.scopes.items()}
        clean = all(result.get('clean') is True for result in results.values())
        if clean:
            clean = all(remove_empty_socket_directory(namespace) for namespace in self.namespaces.values())
        tree = observe_tree(self.root)
        clean = clean and tree['private'] and not tree['sockets'] and not tree['errors']
        try:
            clean = clean and directory_identity(self.root) == self.root_id and shutil.rmtree.avoids_symlink_attacks
        except (OSError, ValueError):
            clean = False
        if clean:
            try:
                shutil.rmtree(self.root)
                clean = not os.path.lexists(self.root)
            except OSError:
                clean = False
        if not clean:
            for name, scope in self.scopes.items():
                if results[name].get('clean') is not True:
                    self.case.retained.extend(scope.retained())
            self.case.retained.append({'kind': 'private-fixture', 'path': str(self.root), 'reason': 'ownership'})
        self.closed = {'schema': 1, 'clean': clean, 'agents': results, 'tree': tree, 'path': str(self.root)}
        return self.closed
