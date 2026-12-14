"""Bind scripted input to original desktop/display children and a private journal."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import time

from lurker_lab.common.jobs import process_identity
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
        self._manage_unsettled = False
        self.observations = []
        self.states = []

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
        if self._manage_unsettled:
            raise DesktopInputUnavailable('desktop-control-state-unsettled')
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
            if (window['width'], window['height']) != (1340, 860):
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

    def linux_create_state(self):
        return self._create_state('linux-create-light-1340x860-100')

    def freebsd_create_state(self):
        return self._create_state('freebsd-create-scrolled-light-1340x860-100')

    def netbsd_create_state(self):
        return self._create_state('netbsd-cgd-create-light-1340x860-100')

    def dragonfly_create_state(self):
        return self._create_state('dragonfly-luks1-create-light-1340x860-100')

    def openbsd_create_state(self):
        return self._create_state('openbsd-softraid-create-light-1340x860-100')

    def _create_state(self, profile):
        """Read only the fixed button and confirmation-indicator projection."""
        if self._failed or not self.pump():
            raise DesktopInputUnavailable('desktop-input-prior-command-unresolved')
        window = self._guard()
        if (window['width'], window['height']) != (1340, 860):
            raise DesktopInputUnavailable('desktop-create-layout-unavailable')
        code, data = self._query('create-control-state', [self._observer['path'], 'linux-create-state',
                                                         str(self.application.pid)], timeout=5)
        try:
            if len(data) > 4096:
                raise ValueError('bounded projection required')
            value = json.loads(data)
            if not isinstance(value, dict) or set(value) != set(window) | {'controls'}:
                raise ValueError('fixed projection fields required')
            if (code != 0 or time.monotonic() >= self._deadline
                    or any(type(value[name]) is not type(expected) or value[name] != expected for name, expected in window.items())):
                raise ValueError('original visible window required')
            controls = value['controls']
            if (not isinstance(controls, dict) or set(controls) != {'light_palette', 'create_enabled', 'create_disabled', 'confirmation'}
                    or any(type(controls[name]) is not bool for name in ('light_palette', 'create_enabled', 'create_disabled'))
                    or controls['light_palette'] is not True or controls['create_enabled'] == controls['create_disabled']
                    or controls['confirmation'] not in {'empty', 'mismatch', 'matches'}):
                raise ValueError('fixed native state projection required')
        except (ValueError, TypeError, KeyError):
            self._failed = True
            raise DesktopInputUnavailable('desktop-create-state-unavailable') from None
        self.states.append({'profile': profile, 'window': deepcopy(window), 'controls': deepcopy(controls)})
        return deepcopy(controls)

    @property
    def retained(self):
        return [child.identity for child in self._commands if not child.pump()]

    def linux_manage_state(self):
        return self._manage_state('linux')

    def netbsd_manage_state(self):
        return self._manage_state('netbsd')

    def openbsd_manage_state(self):
        return self._manage_state('openbsd')

    def _manage_state(self, layout):
        """Read the fixed Manage profile; an unsettled profile authorizes no action."""
        if self._failed or not self.pump():
            raise DesktopInputUnavailable('desktop-input-prior-command-unresolved')
        window = self._guard()
        if (window['width'], window['height']) != (1340, 860):
            raise DesktopInputUnavailable('desktop-manage-layout-unavailable')
        code, data = self._query('manage-control-state', [self._observer['path'], layout + '-manage-state',
                                                         str(self.application.pid)], timeout=5)
        try:
            if len(data) > 4096:
                raise ValueError('bounded projection required')
            value = json.loads(data)
            if (not isinstance(value, dict) or set(value) != set(window) | {'controls'} or code not in {0, 1}
                    or type(value['completed']) is not bool or value['completed'] != (code == 0)
                    or time.monotonic() >= self._deadline
                    or any(type(value[name]) is not type(expected) or value[name] != expected
                           for name, expected in window.items() if name != 'completed')):
                raise ValueError('original visible window and native completion required')
            controls = value['controls']
            if (not isinstance(controls, dict) or set(controls) != {'light_palette', 'manage_selected', 'volume_state', 'unlock_state', 'lock_enabled'}
                    or any(type(controls[name]) is not bool for name in ('light_palette', 'manage_selected', 'lock_enabled'))
                    or controls['volume_state'] not in {'empty', 'one-rw-collapsed', 'one-rw-expanded', 'unrecognized'}
                    or controls['unlock_state'] not in {'unavailable', 'enabled', 'disabled'}
                    or controls['lock_enabled'] != (controls['volume_state'] == 'one-rw-expanded')
                    or (controls['volume_state'] != 'empty' and controls['unlock_state'] != 'unavailable')
                    or (code == 0 and (controls['light_palette'] is not True or controls['manage_selected'] is not True
                                       or controls['volume_state'] == 'unrecognized'))
                    or (code == 1 and controls['volume_state'] != 'unrecognized')):
                raise ValueError('fixed native Manage state projection required')
        except (ValueError, TypeError, KeyError):
            self._failed = True
            raise DesktopInputUnavailable('desktop-manage-state-unavailable') from None
        self.states.append({'profile': layout + '-manage-light-1340x860-100', 'window': deepcopy(window),
                            'completed': code == 0, 'controls': deepcopy(controls)})
        self._manage_unsettled = code != 0
        return deepcopy(controls)

    @property
    def terminals(self):
        facts = []
        for child in self._commands:
            if child.pump():
                facts.append({'process': child.identity, 'exit': child.process.returncode, 'output_eof': True})
        return facts
