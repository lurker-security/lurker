"""Keep one fixed X11 input command and its private pipes in the desktop owner.

The caller must verify the original app/display and obtain a fresh window
identity before construction. Keep this object alive and pump it until terminal;
an observation deadline never authorizes another command or process cleanup.
"""

from copy import deepcopy
import os
from pathlib import Path
import select
import subprocess
import sys
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import sha256_file
from lurker_lab.suites.schema import digest
from .x11_input import x11_input_command


_BOOTSTRAP = '''import os,sys
gate=int(sys.argv[1])
if os.read(gate,1)!=b'X':os._exit(125)
os.close(gate)
try:os.execve(sys.argv[2],sys.argv[2:],os.environ)
except BaseException:os._exit(127)
'''


class X11InputProcess:
    def __init__(self, tool, window, request, *, cwd, environment):
        if not isinstance(tool, dict) or set(tool) != {'path', 'sha256'}:
            raise ValueError('desktop input requires its recorded native tool')
        command = x11_input_command(tool['path'], window, request)
        if sha256_file(tool['path']) != digest(tool['sha256']):
            raise ValueError('desktop input tool changed before dispatch')
        if (not Path(cwd).is_absolute() or not isinstance(environment, dict)
                or not environment.get('DISPLAY') or not environment.get('XAUTHORITY')
                or set(environment) - {'PATH', 'USER', 'LOGNAME', 'HOME', 'TMPDIR', 'LC_ALL', 'LANG', 'TZ',
                                       'DISPLAY', 'XAUTHORITY', 'XDG_SESSION_TYPE', 'WINIT_UNIX_BACKEND', 'SLINT_BACKEND'}
                or any(not isinstance(value, str) or '\0' in value for value in environment.values())):
            raise ValueError('desktop input requires its selected private display environment')
        # Fixed synthetic labels can also occur in the host tool path.
        # All typed bytes still go through the same private stdin pipe.
        if (command.stdin not in {None, b'image', b'0.5', b'refused.luks'}
                and any(command.stdin in value.encode() for value in [*command.argv, str(cwd), *environment.values()])):
            raise ValueError('desktop input text occurs in public launch inputs')
        self._pending = memoryview(command.stdin or b'')
        self._input_complete = command.stdin is None
        self._failure = None
        self._first = None
        self._action = request['action']
        self._output_bytes = 0
        self._tool = tool.copy()
        gate_in, gate_out = os.pipe()
        try:
            self.process = subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', _BOOTSTRAP,
                                            str(gate_in), *command.argv], cwd=cwd, env=environment,
                                           close_fds=True, pass_fds=(gate_in,),
                                           stdin=subprocess.PIPE if command.stdin else subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except BaseException:
            os.close(gate_out)
            raise
        finally:
            os.close(gate_in)
        self._gate = gate_out
        self._readers = [self.process.stdout, self.process.stderr]
        self._writer = self.process.stdin
        for stream in [*self._readers, *([self._writer] if self._writer else [])]:
            os.set_blocking(stream.fileno(), False)
        # No private byte reaches stdin before the original birth is recorded.
        self._identity = {'pid': self.process.pid, 'signature': None, 'signature_tz': 'UTC'}
        try:
            self._identity['signature'] = process_identity(self.process.pid, 'UTC')
            if not self._identity['signature']:
                self._failure = 'input-process-birth-unavailable'
        except (OSError, subprocess.TimeoutExpired):
            self._failure = 'input-launch-unproven'
        if self._failure:
            self._close_gate()
            self._close_input()

    @property
    def identity(self):
        """Return the original birth for the owner's journal before private input."""
        return self._identity.copy()

    def _close_gate(self):
        if self._gate is not None:
            os.close(self._gate)
            self._gate = None

    def refuse(self):
        """Withhold an uncommitted dispatch without signaling its original child."""
        self._failure = self._failure or 'input-owner-refused'
        self._close_input()
        self._close_gate()

    def _release(self):
        if self._gate is None:
            return
        try:
            if sha256_file(self._tool['path']) != self._tool['sha256']:
                self._failure = 'input-tool-changed'
            elif os.write(self._gate, b'X') != 1:
                self._failure = 'input-gate-incomplete'
        except OSError:
            self._failure = 'input-launch-unproven'
        finally:
            self._close_gate()
        if self._failure:
            self._close_input()

    def _close_input(self):
        self._pending = memoryview(b'')
        if self._writer is not None:
            self._writer.close()
            self._writer = None

    def pump(self, wait=0):
        """Drain bounded chunks without keeping native content or sending signals."""
        if not 0 <= wait <= 0.05:
            raise ValueError('desktop input poll interval is outside its bound')
        if self._readers or self._writer:
            writing = [self._writer] if self._writer and self._gate is None else []
            readable, writable, _ = select.select(self._readers, writing, [], wait)
            for stream in readable:
                try:
                    chunk = os.read(stream.fileno(), 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    self._readers.remove(stream)
                    stream.close()
                else:
                    self._output_bytes = min(65537, self._output_bytes + len(chunk))
                    self._failure = self._failure or 'input-command-output'
            for stream in writable:
                try:
                    count = os.write(stream.fileno(), self._pending[:512])
                except BlockingIOError:
                    continue
                except BrokenPipeError:
                    self._failure = self._failure or 'input-pipe-closed'
                    self._close_input()
                    continue
                self._pending = self._pending[count:]
                if not self._pending:
                    self._input_complete = True
                    self._close_input()
        elif self.process.poll() is None and wait:
            time.sleep(wait)
        return self.process.poll() is not None and not self._readers and self._writer is None

    def observe(self, timeout_seconds):
        """Freeze the first observation; later pumps only establish eventual exit."""
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
            raise ValueError('desktop input requires a bounded observation deadline')
        if self._first is not None:
            return deepcopy(self._first)
        deadline = time.monotonic() + timeout_seconds
        self._release()
        terminal = False
        while time.monotonic() < deadline:
            terminal = self.pump(min(0.05, max(0, deadline - time.monotonic())))
            if terminal:
                break
        if not terminal:
            self._failure = self._failure or 'input-deadline'
            # Do not resume unsent keys after the observation deadline. The
            # owner must keep draining this original process before any close.
            self._close_input()
        code = self.process.poll()
        reason = self._failure or ('input-command-exit' if code != 0 else
                                   'input-incomplete' if not self._input_complete else 'ok')
        self._first = {'schema': 1, 'action': self._action, 'process': self._identity.copy(),
                       'status': 'passed' if reason == 'ok' and terminal else 'failed', 'reason': reason,
                       'exit': code, 'input_complete': self._input_complete, 'output_eof': not self._readers,
                       'retained': not terminal, 'output_policy': 'discard', 'output_bytes': self._output_bytes}
        return deepcopy(self._first)
