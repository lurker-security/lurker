"""Original-process client for the fixed helper execution absence observer."""

from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import utc_now, utc_text
from .helper_exec_observer import helper_exec_observer_source
from lurker_lab.suites.linux.linux_guard import administrator_python, root_path
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.suites.schema import timestamp
from lurker_lab.suites.desktop.x11_input_process import _BOOTSTRAP


class HelperExecClient:
    def __init__(self, owner, application, helper_sha256, root, deadline, *, helper_path='/usr/lib/lurker/bin/lurker-helper'):
        if os.getuid() == 0 or owner['uid'] != os.getuid() or application.poll() is not None:
            raise ValueError('helper execution observer requires its assigned login application')
        self.owner, self.application = owner.copy(), application
        self.helper_path = str(root_path(helper_path))
        self.helper_sha256 = helper_sha256
        self.root = private_directory(root)
        self.deadline = min(timestamp(deadline), utc_now() + timedelta(seconds=300))
        self.deadline_text = utc_text(self.deadline)
        self.guardian = linux_process_identity(os.getpid())
        self.app_native = linux_process_identity(application.pid)
        self.process = self.ready = self.completed = None
        self.identity = None
        self.readers = {}
        self.buffer = bytearray()
        self.frames = []
        self.captured = 0
        self.failure = None
        self.controls = {}

    def _fail(self, reason):
        self.failure = self.failure or reason

    def _remaining(self):
        return max(0, (self.deadline - utc_now()).total_seconds())

    def _pump(self, wait=0):
        if not self.readers:
            if wait:
                time.sleep(wait)
            return
        for stream in select.select(list(self.readers), [], [], wait)[0]:
            try:
                data = os.read(stream.fileno(), 65536)
            except BlockingIOError:
                continue
            if not data:
                self.readers.pop(stream)
                stream.close()
                continue
            self.captured += len(data)
            if self.readers[stream] == 'stderr' or self.captured > 262144:
                self._fail('helper-exec-observer-output-invalid')
                continue
            if self.failure:
                continue
            self.buffer.extend(data)
            while b'\n' in self.buffer:
                raw, _, extra = self.buffer.partition(b'\n')
                self.buffer = bytearray(extra)
                try:
                    value = load_json(bytes(raw)) if len(raw) <= 65536 else None
                except (ValueError, TypeError):
                    value = None
                if not isinstance(value, dict) or type(value.get('schema')) is not int or value['schema'] != 1 or len(self.frames) >= 8:
                    self._fail('helper-exec-observer-frame-invalid')
                    break
                if value.get('state') == 'refused':
                    fields = {'schema', 'state', 'error_type', 'error', 'resources_closed', 'failure_site'}
                    pending = value.get('pending', [])
                    if (set(value) in (fields, fields | {'pending'})
                            and value['error_type'] in {'ValueError', 'OSError', 'TimeoutError', 'NameError', 'KeyError', 'PermissionError', 'FileNotFoundError'}
                            and value['error'] == 'original helper execution observation is unproven'
                            and type(value['resources_closed']) is bool
                            and isinstance(pending, list) and len(pending) <= 64
                            and value['resources_closed'] == (not pending)
                            and all(isinstance(item, dict) and set(item) == {'pid', 'boot', 'original_start_ticks'}
                                    and type(item['pid']) is int and item['pid'] > 1 and item['boot'] == self.owner['boot']
                                    and type(item['original_start_ticks']) is int and item['original_start_ticks'] > 0 for item in pending)
                            and isinstance(value['failure_site'], dict)
                            and set(value['failure_site']) == {'function', 'line'}
                            and isinstance(value['failure_site']['function'], str)
                            and value['failure_site']['function'].isidentifier()
                            and type(value['failure_site']['line']) is int and 0 < value['failure_site']['line'] < 10000):
                        atomic_json(self.root / 'refused.json', value)
                    self._fail('helper-exec-observer-refused')
                    break
                self.frames.append(value)
            if len(self.buffer) > 65536:
                self.buffer.clear()
                self._fail('helper-exec-observer-frame-limit')

    def _write(self, value):
        pending = memoryview((json.dumps(value, sort_keys=True, allow_nan=False, separators=(',', ':')) + '\n').encode())
        while pending and self._remaining() > 0 and self.failure is None:
            self._pump()
            if not select.select([], [self.process.stdin], [], min(0.05, self._remaining()))[1]:
                continue
            try:
                count = os.write(self.process.stdin.fileno(), pending)
            except BlockingIOError:
                continue
            except BrokenPipeError:
                break
            pending = pending[count:]
        if pending:
            self._fail('helper-exec-observer-input-unconfirmed')

    def _receive(self, state):
        limit = time.monotonic() + min(10, self._remaining())
        while not self.frames and not self.failure and time.monotonic() < limit:
            self._pump(min(0.05, max(0, limit - time.monotonic())))
            if self.process.poll() is not None and not self.readers:
                break
        if self.failure or not self.frames or self._remaining() <= 0:
            self._fail('helper-exec-observer-response-unavailable')
            raise ValueError('original helper execution observation is unavailable')
        value = self.frames.pop(0)
        if value.get('state') != state:
            self._fail('helper-exec-observer-response-invalid')
            raise ValueError('original helper execution response is invalid')
        return value

    def start(self):
        if self.process is not None or (self.root / 'launch.json').exists() or self._remaining() <= 0:
            raise ValueError('helper execution observer cannot repeat its original launch')
        source = self._source()
        request = {'schema': 1, 'lock': self.owner, 'guardian': self.guardian, 'application': self.app_native,
                   'helper_sha256': self.helper_sha256}
        self.process = subprocess.Popen([str(root_path(Path('/usr/bin/sudo').resolve(strict=True))), '-n',
             administrator_python(), '-I', '-S', '-B', '-c', source], cwd=self.root,
             env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'},
             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, close_fds=True)
        self.identity = {'pid': self.process.pid, 'signature': None, 'signature_tz': 'UTC'}
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            os.set_blocking(stream.fileno(), False)
        self.readers = {self.process.stdout: 'stdout', self.process.stderr: 'stderr'}
        try:
            self.identity['signature'] = process_identity(self.process.pid, 'UTC')
            atomic_json(self.root / 'launch.json', {'schema': 1, 'process': self.identity, 'request': request,
                        'deadline': self.deadline_text, 'source_sha256': hashlib.sha256(source.encode()).hexdigest()})
            if not self.identity['signature']:
                raise ValueError('execution observer original birth is unavailable')
            self._write({'schema': 1, 'request': request, 'deadline': self.deadline_text})
            value = self._receive('ready')
            if (set(value) != {'schema', 'state', 'observer', 'guardian', 'application', 'deadline', 'helper'}
                    or value['guardian'] != self.guardian or value['application'] != self.app_native
                    or value['deadline'] != self.deadline_text or value['observer'].get('uids') != [0] * 4
                    or value['observer'].get('boot') != self.owner['boot']
                    or value['observer'].get('namespaces') != self.guardian['namespaces']
                    or value['helper'].get('path') != self.helper_path or value['helper'].get('sha256') != self.helper_sha256):
                raise ValueError('execution observer readiness differs from original admission')
            self.ready = value
            atomic_json(self.root / 'ready.json', value)
            return value
        except BaseException:
            self._fail('helper-exec-observer-start-unproven')
            if not self.process.stdin.closed:
                self.process.stdin.close()
            raise

    def _source(self):
        return helper_exec_observer_source(self.helper_path)

    def _completion_fields(self):
        return {'schema', 'state', 'observer', 'application', 'controls', 'unexpected_executions', 'retirement', 'resources_closed'}

    def _retirement_valid(self, value):
        return value['retirement'] == {'schema': 1, 'events': 2, 'allowed': 2, 'mark_removed': True, 'queue_empty': True, 'file_unchanged': True}

    def control(self, role):
        if role not in {'before', 'after'} or role in self.controls or self.ready is None or self.failure:
            raise ValueError('helper execution control phase is unavailable')
        gate_in, gate_out = os.pipe()
        try:
            process = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', _BOOTSTRAP, str(gate_in),
                                        self.helper_path, 'capabilities'], cwd=self.root,
                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(gate_in,), close_fds=True)
        except BaseException:
            os.close(gate_out)
            raise
        finally:
            os.close(gate_in)
        record = {'process': process, 'native': None, 'readers': [process.stdout, process.stderr]}
        self.controls[role] = record
        for stream in record['readers']:
            os.set_blocking(stream.fileno(), False)
        try:
            native = linux_process_identity(process.pid)
            record['native'] = native
            atomic_json(self.root / (role + '.json'), {'schema': 1, 'process': native})
            self._write({'schema': 1, 'action': 'register', 'role': role, 'process': native})
            value = self._receive('registered')
            if value != {'schema': 1, 'state': 'registered', 'role': role, 'process': native}:
                raise ValueError('execution observer did not admit the original gated control')
            if os.write(gate_out, b'X') != 1:
                raise ValueError('execution control gate is incomplete')
        except BaseException:
            self._fail('helper-exec-control-admission-unproven')
            raise
        finally:
            os.close(gate_out)
        captured = 0
        while self._remaining() > 0 and (process.poll() is None or record['readers']):
            self._pump()
            captured += self._drain(record, 0.05)
            if captured > 65536:
                self._fail('helper-exec-control-output-limit')
        if process.poll() != 0 or record['readers'] or self.failure:
            self._fail('helper-exec-control-unproven')
            raise ValueError('original helper execution control did not complete')
        atomic_json(self.root / (role + '-terminal.json'), {'schema': 1, 'process': native, 'exit': 0, 'output_eof': True})

    def _drain(self, record, wait):
        count = 0
        if record['readers']:
            for stream in select.select(record['readers'], [], [], wait)[0]:
                try:
                    data = os.read(stream.fileno(), 4096)
                except BlockingIOError:
                    continue
                if data:
                    count += len(data)
                else:
                    record['readers'].remove(stream)
                    stream.close()
        elif record['process'].poll() is None:
            time.sleep(wait)
        return count

    def begin(self):
        self._write({'schema': 1, 'action': 'begin'})
        if self._receive('begun') != {'schema': 1, 'state': 'begun'}:
            self._fail('helper-exec-observer-begin-unproven')
            raise ValueError('helper execution observation did not begin')

    def finish(self):
        self._write({'schema': 1, 'action': 'finish'})
        value = self._receive('completed')
        self.process.stdin.close()
        while self._remaining() > 0 and (self.process.poll() is None or self.readers):
            self._pump(0.05)
        expected_controls = {role: record['native'] for role, record in self.controls.items()}
        if (set(value) != self._completion_fields()
                or value['observer'] != self.ready['observer'] or value['application'] != self.app_native
                or value['controls'] != expected_controls or set(expected_controls) != {'before', 'after'}
                or value['unexpected_executions'] != 0 or value['resources_closed'] is not True
                or not self._retirement_valid(value)
                or self.process.poll() != 0 or self.readers or self.frames or self.buffer or self.failure):
            self._fail('helper-exec-observer-completion-unproven')
            raise ValueError('helper execution observer retirement is unproven')
        self.completed = value
        atomic_json(self.root / 'completed.json', value)
        return value

    def wait(self):
        if self.process is None:
            return
        if not self.process.stdin.closed:
            self.process.stdin.close()
        while self.process.poll() is None or self.readers or any(record['process'].poll() is None or record['readers'] for record in self.controls.values()):
            self._pump(0.05)
            for record in self.controls.values():
                self._drain(record, 0)
        atomic_json(self.root / 'eventual.json', {'schema': 1, 'process': self.identity, 'exit': self.process.returncode,
                    'controls_reaped': all(record['process'].poll() is not None and not record['readers'] for record in self.controls.values())})
