"""Opt-in protected root preparation controls; no candidate or backend is started."""

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.packages.elf_runtime import runtime_manifest
from lurker_lab.suites.planning.catalog import BITCOIN
from lurker_lab.suites.file_crypto.isolation_authority import administrator_python
from lurker_lab.suites.file_crypto.isolation_devices import native_file_devices
from lurker_lab.suites.file_crypto.isolation_program import administrator_source
from lurker_lab.suites.file_crypto.isolation_input import public_input_packet
from lurker_lab.common.checks.native_probe import native_query


@unittest.skipUnless(os.environ.get('LURKER_LAB_ISOLATION_HOST') and os.environ.get('LURKER_LAB_FILE_TOOLS'),
                     'native file isolation and machine owner were not explicitly assigned')
class NativeIsolationRootControls(unittest.TestCase):
    exercise_startup = False
    file_io = False
    public_input = False
    file_case = False

    def test_both_protected_dependency_roots_follow_the_declared_lifecycle(self):
        identity = Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_text()))
        self.assertNotEqual(identity.system, 'Darwin')
        selected = json.loads(Path(os.environ['LURKER_LAB_FILE_TOOLS']).read_text())
        program, python = administrator_source(identity.system), administrator_python(identity.system)
        case_program = administrator_source(identity.system, 'file-case') if self.file_case else None
        operation = 'isolation-control-' + uuid.uuid4().hex
        journal = Path.cwd() / operation
        journal.mkdir(mode=0o700)
        counter = 0
        def command(argv):
            nonlocal counter
            counter += 1
            result = native_query(journal, 'command-' + str(counter), argv, timeout=45, limit=2*1024*1024)
            return SimpleNamespace(returncode=result['exit'], stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self, argv):
                result = command(argv)
                if result.returncode:
                    raise RuntimeError('native machine-lock control failed')
                return result
        lock = HostLock(Transport(), identity, uuid.uuid4().hex, operation)
        owner = lock.acquire()
        transactions, states = {}, {}
        atomic_json(journal / 'owner.json', owner)
        def call(request, expected=0):
            nonlocal counter
            request_path = journal / ('request-' + str(counter + 1) + '.json')
            atomic_json(request_path, request)
            # The login-user shell opens the request before sudo. No root
            # file-reading option or credential-bearing argument is required.
            script = 'request=$1; shift; exec "$@" < "$request"'
            source = case_program if request['action'] in ('file-case', 'inspect-file-case', 'retire-file-case') else program
            result = command(['/bin/sh', '-c', script, 'file-root-control', str(request_path),
                              identity.sudo, '-n', python, '-I', '-S', '-B', '-c', source])
            value = json.loads(result.stdout)
            self.assertEqual(result.returncode, expected, value.get('error', 'unexpected root operation exit'))
            self.assertEqual(result.stderr, b'')
            return value
        def loader(argv):
            result = command(argv)
            return {'exit': result.returncode, 'stdout': result.stdout.decode(), 'stderr': result.stderr.decode()}
        try:
            self.assertEqual(lock.inspect(), owner)
            host_devices = native_file_devices() if self.file_io else None
            packet = public_input_packet(Path(os.environ['LURKER_LAB_PUBLIC_INPUT']).read_bytes()) if self.public_input else None
            boundary = '/bin/echo'
            if self.exercise_startup:
                compiler = shutil.which('cc')
                self.assertIsNotNone(compiler, 'native startup control requires the setup C compiler')
                boundary = str(journal / 'inert-startup')
                fixture = 'fixtures/isolation-case.c' if self.file_case else ('fixtures/isolation-file-io.c' if self.file_io else 'fixtures/isolation-startup.c')
                source = Path(__file__).resolve().parents[2] / fixture
                flags = ['-DPUBLIC_INPUT_BYTES=' + str(BITCOIN['bytes'])] if self.public_input else []
                compiled = command([str(Path(compiler).resolve(strict=True)), *flags, str(source), '-o', boundary])
                self.assertEqual(compiled.returncode, 0, 'native inert startup boundary did not compile')
                Path(boundary).chmod(0o755)
            for missing, retained in (('gnupg', 'openssl'), ('openssl', 'gpg')):
                entry = {'Linux': '/usr/lib/lurker/bin/lurker', 'NetBSD': '/usr/pkg/bin/lurker'}.get(identity.system, '/usr/local/bin/lurker')
                records = {}
                for executable, target in ((boundary, entry), (selected[retained], None)):
                    manifest = runtime_manifest(executable, identity.system, loader)
                    for record in manifest['files']:
                        path = record['path']
                        if path == manifest['entry']:
                            if target is not None:
                                path = target
                            elif retained == 'openssl' and Path(path).name != 'openssl':
                                path = '/usr/local/bin/eopenssl'
                        record = record | {'path': path}
                        if path in records:
                            self.assertEqual(records[path], record)
                        records[path] = record
                search = ':'.join(dict.fromkeys([str(Path(selected[retained]).parent), '/usr/local/bin', '/usr/pkg/bin', '/usr/bin', '/bin']))
                tx = uuid.uuid4().hex
                request = {'schema': 1, 'action': 'prepare', 'transaction': tx, 'lock': owner,
                    'specification': {'schema': 1, 'system': identity.system, 'entry': entry,
                                      'missing': missing, 'search_path': search, 'files': list(records.values())}}
                if self.file_io:
                    request['specification'].update(schema=2, io_profile='file')
                if self.public_input:
                    request['specification'].update(schema=3, public_input=packet)
                transactions[tx], states[tx] = request, 'uncertain'
                atomic_json(journal / 'transactions.json', {'states': states, 'requests': transactions})
                initial = {key: value for key, value in request.items() if key != 'specification'} | {'action': 'inspect'}
                self.assertEqual(call(initial)['state'], 'absent')
                prepared = call(request)
                states[tx] = 'prepared'
                self.assertEqual(prepared['state'], 'prepared-unstarted')
                self.assertTrue(prepared['missing']['absent'])
                self.assertGreater(len(prepared['present']['present']), 0)
                if self.public_input:
                    public = prepared['public_input']
                    self.assertEqual((public['path'], public['bytes'], public['sha256'], public['uid'], public['mode']),
                                     ('/work/payload/input.pdf', BITCOIN['bytes'], BITCOIN['sha256'], identity.uid, 0o600))
                    sealed = next(item for item in prepared['tree'] if item['path'] == public['path'])
                    self.assertEqual((sealed['inode'], sealed['sha256']), (public['inode'], public['sha256']))
                if self.file_io:
                    nodes = prepared['devfs']['view']['nodes'] if 'devfs' in prepared else prepared['devices']
                    self.assertEqual(len(nodes), 4)
                    self.assertEqual([node['source'] for node in nodes], host_devices)
                self.assertTrue(all(item['uid'] == 0 and item['mode'] == 0o755 for item in prepared['copies']))
                for node in prepared['tree']:
                    self.assertEqual(node['uid'], identity.uid if node['path'].startswith('/work') else 0)
                self.assertEqual(call(request), prepared)
                inspect = {key: value for key, value in request.items() if key != 'specification'} | {'action': 'inspect'}
                self.assertEqual(call(inspect), prepared)
                call(inspect | {'lock': owner | {'token': '0'*32}}, expected=1)
                changed = copy.deepcopy(request)
                changed['specification']['files'][0]['sha256'] = '0'*64
                call(changed, expected=1)
                self.assertEqual(call(inspect), prepared)
                retirement = 'retire-unstarted'
                if self.file_case:
                    states[tx] = 'file-case-started'
                    atomic_json(journal / 'transactions.json', {'states': states, 'requests': transactions})
                    self.assertEqual(call(inspect | {'action': 'inspect-file-case'})['state'], 'file-case-not-started')
                    started = call(inspect | {'action': 'file-case'})
                    self.assertEqual(started['state'], 'file-case-terminal')
                    self.assertEqual(set(started['commands']), {'backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt'})
                    for name, value in started['commands'].items():
                        self.assertTrue(value['observation']['protocol_valid'], (name, value['observation']['protocol_error']))
                        self.assertEqual(value['preexec']['uid'], identity.uid)
                        self.assertTrue(value['preexec']['administrator_removed'])
                        self.assertEqual(value['preexec']['exec_descriptors'], [0, 1, 2])
                        self.assertEqual(value['terminal']['exit'], 7 if name == 'missing-backend' else 0)
                    self.assertTrue(started['commands']['backend-version']['observation']['diagnostics']['backend-version'])
                    self.assertTrue(started['commands']['missing-backend']['observation']['diagnostics']['dependency'])
                    self.assertTrue(all(type(value) is bool and value for value in started['facts'].values()), started['facts'])
                    self.assertEqual(call(inspect | {'action': 'file-case'}), started)
                    call(inspect | {'action': 'retire-unstarted'}, expected=1)
                    inspect = inspect | {'action': 'inspect-file-case'}
                    self.assertEqual(call(inspect), started)
                    retirement = 'retire-file-case'
                elif self.exercise_startup:
                    states[tx] = 'started'
                    atomic_json(journal / 'transactions.json', {'states': states, 'requests': transactions})
                    started = call(inspect | {'action': 'startup'})
                    self.assertEqual((started['state'], started['exit'], started['observation_error']), ('startup-terminal', 0, None))
                    self.assertGreater(started['captured_bytes'], 0)
                    self.assertEqual(started['preexec']['uid'], identity.uid)
                    self.assertIn(started['preexec']['groups'], ([], [started['preexec']['gid']]))
                    self.assertEqual(started['preexec']['supplementary_groups'], [])
                    self.assertEqual(started['preexec']['exec_descriptors'], [0, 1, 2])
                    self.assertTrue(started['preexec']['administrator_removed'])
                    self.assertEqual(call(inspect | {'action': 'startup'}), started)
                    self.assertEqual(call(inspect), started)
                    call(inspect | {'action': 'retire-unstarted'}, expected=1)
                    retirement = 'retire-startup'
                retired = call(inspect | {'action': retirement})
                self.assertEqual((retired['state'], retired['root_absent'], retired['execution_started']),
                                 ('retired-file-case', True, True) if self.file_case else (
                                     ('retired-startup', True, True) if self.exercise_startup else ('retired-unstarted', True, False)))
                if self.exercise_startup:
                    self.assertEqual(retired['references']['processes'], [])
                else:
                    self.assertIn(retired['preparation_process']['state'], {'absent', 'replaced'})
                states[tx] = 'retired'
                self.assertEqual(call(inspect | {'action': retirement}), retired)
                self.assertEqual(call(inspect), retired)
            if self.file_io:
                self.assertEqual(native_file_devices(), host_devices)
        finally:
            # Preserve the original transaction and lock on uncertain creation.
            # Successful prepared-but-unstarted roots may use only their guarded
            # retirement operation; a failed proof keeps the ownership intact.
            for tx, state in list(states.items()):
                if state != 'retired':
                    action = 'inspect-file-case' if state == 'file-case-started' else 'inspect'
                    request = {key: value for key, value in transactions[tx].items() if key != 'specification'} | {'action': action}
                    try:
                        value = call(request)
                        if value['state'] == 'absent':
                            states[tx] = 'absent'
                        elif value['state'] in {'file-case-terminal', 'file-case-uncertain'}:
                            retired = call(request | {'action': 'retire-file-case'})
                            if retired['state'] == 'retired-file-case':
                                states[tx] = 'retired'
                        elif value['state'] == 'file-case-not-started':
                            retired = call(request | {'action': 'retire-unstarted'})
                            if retired['state'] == 'retired-unstarted':
                                states[tx] = 'retired'
                        elif value['state'] == 'preparation-uncertain':
                            action = 'retire-device-preparation' if value['device_mounted'] else 'retire-unprepared'
                            retired = call(request | {'action': action})
                            if retired['state'] == 'retired-unprepared':
                                states[tx] = 'retired'
                        elif value['state'] == 'prepared-unstarted':
                            retired = call(request | {'action': 'retire-unstarted'})
                            if retired['state'] == 'retired-unstarted':
                                states[tx] = 'retired'
                        elif value['state'] in {'startup-terminal', 'startup-uncertain'}:
                            retired = call(request | {'action': 'retire-startup'})
                            if retired['state'] == 'retired-startup':
                                states[tx] = 'retired'
                    except BaseException:
                        pass
            atomic_json(journal / 'transactions.json', {'states': states, 'requests': transactions})
            if all(value in {'retired', 'absent'} for value in states.values()):
                lock.release()
                self.assertIsNone(lock.inspect())
                atomic_json(journal / 'completion.json', {'schema': 1, 'state': 'clean', 'transactions': states})
            else:
                atomic_json(journal / 'retained.json', {'schema': 1, 'owner': owner, 'transactions': states})
