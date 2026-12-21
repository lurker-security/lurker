"""Bind scripted input to original desktop/display children and a private journal."""

from copy import deepcopy
import json
from pathlib import Path
import platform
import subprocess
import time

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import sha256_file
from .x11_input import x11_input_command
from .x11_input_process import X11InputProcess


class DesktopInputUnavailable(Exception):
    pass


class X11InputOwner:
    def __init__(self, *, application, server, window, tools, binary, observer,
                 cwd, environment, deadline, query, track):
        self.application, self.server = application[0], server[0]
        self._births = (deepcopy(application[1]), deepcopy(server[1]))
        self._window = deepcopy(window)
        self._tools = deepcopy(tools)
        self._binary, self._observer = deepcopy(binary), deepcopy(observer)
        self._environment = environment.copy()
        self._authority = sha256_file(environment['XAUTHORITY'])
        self._cwd, self._deadline = Path(cwd), deadline
        self._query, self._track = query, track
        self._commands = []
        self._failed = False
        self.observations = []
        self.states = []
        self.features = []

    def _guard(self, action='identity', control=None):
        if self._failed or time.monotonic() >= self._deadline:
            raise DesktopInputUnavailable('desktop-input-owner-unavailable')
        try:
            for process, birth in zip((self.application, self.server), self._births):
                if (process.poll() is not None or birth['pid'] != process.pid or not birth.get('signature')
                        or process_identity(process.pid, 'UTC') != birth['signature']):
                    raise DesktopInputUnavailable('desktop-input-original-process-changed')
            for record in (self._binary, self._observer, *self._tools.values()):
                if sha256_file(record['path']) != record['sha256']:
                    raise DesktopInputUnavailable('desktop-input-installed-bytes-changed')
            if sha256_file(self._environment['XAUTHORITY']) != self._authority:
                raise DesktopInputUnavailable('desktop-input-display-authority-changed')
            argv = [self._observer['path'], action, str(self.application.pid)]
            if action == 'drop-sample':
                argv.append(self._window['window'])
            code, data = self._query('input-window', argv, timeout=5, control=control)
            if len(data) > 4096:
                raise DesktopInputUnavailable('desktop-input-window-invalid')
            window = json.loads(data)
            x11_input_command(self._tools['xdotool']['path'], window, {'action': 'focus'})
            if (code != 0 or window['pid'] != self.application.pid
                    or any(window[name] != self._window[name] for name in ('window', 'width', 'height'))):
                raise DesktopInputUnavailable('desktop-input-window-changed')
            if time.monotonic() >= self._deadline:
                raise DesktopInputUnavailable('desktop-input-deadline')
            return window
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            raise DesktopInputUnavailable('desktop-input-ownership-unproven') from None

    def dispatch(self, request, *, timeout_seconds=30):
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
            raise ValueError('desktop input deadline is outside its bound')
        if self._failed or not self.pump():
            raise DesktopInputUnavailable('desktop-input-prior-command-unresolved')
        window = self._guard()
        child = X11InputProcess(self._tools['xdotool'], window, request,
                                cwd=self._cwd, environment=self._environment)
        # Retain the original object before a journal write or repeated guard
        # can fail. No event or private input has passed its execution gate.
        self._commands.append(child)
        try:
            self._track(child.process, {'role': 'desktop-input', **child.identity})
            self._guard()
            remaining = min(timeout_seconds, int(self._deadline - time.monotonic()))
            if remaining < 1:
                raise DesktopInputUnavailable('desktop-input-deadline')
        except BaseException:
            child.refuse()
            self._failed = True
            raise
        result = child.observe(remaining)
        self.observations.append(deepcopy(result))
        if result['status'] != 'passed':
            self._failed = True
            raise DesktopInputUnavailable('desktop-' + result['reason'])
        return deepcopy(result)

    def pump(self, wait=0):
        """Drain every original input process; do not stop after the first one."""
        terminal = True
        for child in self._commands:
            if not child.pump(wait):
                terminal = False
        return terminal

    def checkpoint(self, *, expected_selection=None):
        """Require the original responsive form and optionally a private field round trip."""
        if self._failed or not self.pump():
            raise DesktopInputUnavailable('desktop-input-prior-command-unresolved')
        try:
            window = self._guard('ping')
            if (window['width'], window['height']) != (1160, 820):
                raise DesktopInputUnavailable('desktop-input-layout-unavailable')
            if expected_selection is not None:
                if type(expected_selection) is not bytes or not 1 <= len(expected_selection) <= 4096:
                    raise ValueError('bounded field comparison required')
                self._guard('selection-matches', expected_selection)
        except BaseException:
            self._failed = True
            raise
        state = {'window': window, 'input_count': len(self.observations),
                 'selection_verified': expected_selection is not None}
        self.states.append(deepcopy(state))
        return state

    def drop_sample(self):
        """Deliver the one approved sample through the original private display."""
        self.checkpoint()
        self._guard('drop-sample')
        self.checkpoint()

    def capture(self, window):
        from .x11_capture import capture_window

        image = capture_window(self._observer, self._environment, window, self._cwd)
        self.checkpoint()
        return image

    def children_idle(self):
        """Do not bind a half-written image or a mount still in its helper operation."""
        # DragonFly's full process list includes kernel threads with negative PIDs.
        # Select the desktop and its descendants to keep strict PID checks.
        selection = ['-R', '-p', str(self.application.pid)] if platform.system() == 'DragonFly' else ['-ax']
        code, output = self._query('desktop-children', ['/bin/ps', *selection, '-o', 'pid=', '-o', 'ppid='], timeout=5)
        rows = [row.split() for row in output.splitlines()]
        if code or any(len(row) != 2 or not all(number.isdigit() for number in row) for row in rows):
            raise DesktopInputUnavailable('desktop-child-inventory-invalid')
        pid = str(self.application.pid).encode('ascii')
        if sum(child == pid for child, _ in rows) != 1:
            raise DesktopInputUnavailable('desktop-original-process-unavailable')
        return all(parent != pid for _, parent in rows)

    @property
    def retained(self):
        return [child.identity for child in self._commands if not child.pump()]

    @property
    def terminals(self):
        facts = []
        for child in self._commands:
            if child.pump():
                facts.append({'process': child.identity, 'exit': child.process.returncode, 'output_eof': True})
        return facts
