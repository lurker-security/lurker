"""Run the installed Linux desktop on an isolated software Wayland compositor."""

import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile
from lurker_lab.common.scratch import qa_workspace
import time

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.bundles import load_json
from .desktop_smoke import installed_desktop
from lurker_lab.suites.packages.installed import installed_under_lock, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_guard import root_path
from .wayland_recipe import wayland_recipe
from .wayland_window import owned_wayland_window, software_toplevel_presented, wayland_input_events


def sway_result(argv, environment):
    result = subprocess.run(argv, env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    if result.returncode != 0 or len(result.stdout) > 1024**2:
        raise ValueError('private Sway IPC did not return its bounded native result')
    return load_json(result.stdout)


class DisplayUnavailable(Exception):
    pass


class PrivateWaylandDesktop:
    def __init__(self, case, environment, tools, desktop):
        self.case, self.tools, self.desktop = case, tools, desktop
        self.runtime = Path(tempfile.mkdtemp(prefix='lurker-wayland-', dir=qa_workspace())).resolve(strict=True)
        self.environment = environment | {'XDG_RUNTIME_DIR': str(self.runtime), 'XDG_SESSION_TYPE': 'wayland',
                                          'WLR_BACKENDS': 'headless', 'WLR_RENDERER': 'pixman', 'WLR_HEADLESS_OUTPUTS': '1',
                                          'WINIT_UNIX_BACKEND': 'wayland', 'SLINT_BACKEND': 'winit-software', 'LC_ALL': 'C'}
        self.log = case.work / 'wayland-client.trace'
        self.server = self.app = self.socket = self.window = None
        self.close_sent = False
        self.deadline = time.monotonic() + 120

    def wait_for(self, read):
        while time.monotonic() < self.deadline:
            self.case.guard()
            observed = read()
            if observed:
                return observed
            time.sleep(0.05)
        raise TimeoutError('private Wayland observation did not complete')

    def start_server(self):
        config = self.runtime / 'sway.conf'
        config.write_text('xwayland disable\ndefault_border none\n')
        self.server = subprocess.Popen([self.tools['sway']['path'], '--config', str(config)], env=self.environment,
                                       cwd=self.runtime, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
        self.socket = self.runtime / f'sway-ipc.{os.getuid()}.{self.server.pid}.sock'

        def ready():
            if self.server.poll() is not None:
                raise DisplayUnavailable('private compositor stopped before it opened its display')
            displays = [path for path in self.runtime.iterdir() if re.fullmatch(r'wayland-[0-9]+', path.name)]
            if not displays or not self.socket.exists():
                return None
            if len(displays) != 1:
                raise ValueError('private Wayland runtime has more than one display')
            for path in (self.socket, displays[0]):
                info = path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                    raise ValueError('Wayland display socket has a different native owner')
            return displays[0].name

        try:
            self.environment['WAYLAND_DISPLAY'] = self.wait_for(ready)
        except TimeoutError:
            raise DisplayUnavailable('private compositor did not open its display') from None
        tree = self.ipc('get_tree')
        if tree.get('type') != 'root':
            raise ValueError('private Sway compositor has no native root')

    def ipc(self, kind, *args):
        if self.server.poll() is not None:
            raise ValueError('private Sway compositor stopped')
        return sway_result([self.tools['swaymsg']['path'], '-s', str(self.socket), '-r', '-t', kind, *args], self.environment)

    def start_app(self):
        with self.log.open('xb') as trace:
            self.app = subprocess.Popen([self.desktop['path']], env=self.environment | {'WAYLAND_DEBUG': 'client'},
                                        cwd=self.case.work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=trace, start_new_session=True)

        def current():
            if self.app.poll() is not None:
                raise ValueError('installed desktop exited before native Wayland observation')
            return owned_wayland_window(self.ipc('get_tree'), self.app.pid)

        self.window = self.wait_for(current)
        return self.window

    def trace(self):
        with self.log.open('rb') as trace:
            return trace.read(1024**2 + 1)

    def events(self):
        return wayland_input_events(self.trace())

    def input(self):
        if (self.app.poll() is not None or owned_wayland_window(self.ipc('get_tree'), self.app.pid) != self.window
                or self.events() != {'keys': [], 'sent': [], 'closes': 0}):
            raise ValueError('original Wayland window or input baseline changed')
        # The headless seat initially has no keyboard. Give the application
        # time to bind the new keyboard before the fixed press and release.
        argv = [self.tools['wtype']['path'], '-s', '1000', '-P', 'Tab', '-s', '200', '-p', 'Tab']
        result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10,
                                env=self.environment | {'WAYLAND_DEBUG': 'client'})
        sent = wayland_input_events(result.stderr)['sent']
        if (result.returncode != 0 or len(sent) != 2 or [value[1] for value in sent] != [1, 0] or sent[0][0] != sent[1][0]):
            raise ValueError('native virtual keyboard did not send one press and release')
        def receive():
            if self.app.poll() is not None:
                raise ValueError('installed desktop exited during native input')
            keys = self.events()['keys']
            return keys if len(keys) >= 2 else None

        received = self.wait_for(receive)
        if self.app.poll() is not None or owned_wayland_window(self.ipc('get_tree'), self.app.pid) != self.window:
            raise ValueError('Wayland window changed during native input')
        return {'sent': sent, 'received': received}

    def close_app(self):
        if (not self.window or self.close_sent or self.app.poll() is not None
                or owned_wayland_window(self.ipc('get_tree'), self.app.pid) != self.window):
            raise ValueError('native close requires the same live Wayland window')
        self.close_sent = True
        response = self.ipc('command', f'[con_id={self.window["id"]}] kill')
        if response != [{'success': True}]:
            raise ValueError('private compositor did not accept the original window close')
        return self.app.wait(timeout=15)

    def cleanup(self):
        if self.app is not None and self.app.poll() is None and self.window and not self.close_sent:
            self.close_app()
        if self.app is not None and self.app.poll() is None:
            return False
        if self.server is not None and self.server.poll() is None:
            if self.socket is None or not self.socket.exists():
                if self.app is not None:
                    return False
                self.server.terminate()
                self.server.wait(timeout=15)
            else:
                subprocess.run([self.tools['swaymsg']['path'], '-s', str(self.socket), '-t', 'command', 'exit'],
                               env=self.environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=5)
                if self.server.wait(timeout=15) != 0:
                    return False
        self.log.unlink(missing_ok=True)
        shutil.rmtree(self.runtime)
        return True


def run_wayland_desktop(case, inputs, identity, state, owner):
    expected = wayland_recipe(identity.host_id)
    if (case.recipe != expected or case.planned['key'] != expected['key'] or platform.system() != 'Linux'
            or identity.system != 'Linux' or not 0 < identity.uid == os.getuid() == os.geteuid()
            or not installed_under_lock(state, owner)):
        raise ValueError('Wayland case requires its original assigned Linux package and login')
    case.guard()
    desktop = installed_desktop(case, state)
    tools, missing = {}, []
    for name in ('sway', 'swaymsg', 'wtype'):
        path = shutil.which(name, path=inputs.environment['PATH'])
        if path is None:
            missing.append(name)
            continue
        binary = root_path(Path(path).resolve(strict=True))
        tools[name] = {'path': str(binary), 'sha256': sha256_file(binary)}
    if missing:
        case.block('display', {'capability': 'native-wayland-tools', 'missing': missing})
    case.add_evidence('native-wayland-tools', tools)
    case.check('native-wayland-tools-ready', all(sha256_file(value['path']) == value['sha256'] for value in tools.values()))
    session = PrivateWaylandDesktop(case, private_environment(case, inputs), tools, desktop)
    unavailable = False
    try:
        session.start_server()
        case.check('private-wayland-display-ready', True)
        observed = session.start_app()
        case.add_evidence('native-wayland-window', observed)
        case.check('original-wayland-window-mapped', True)
        case.check('software-toplevel-presented', session.wait_for(lambda: software_toplevel_presented(session.trace())))
        observed = session.input()
        case.add_evidence('native-wayland-input', observed)
        case.check('original-wayland-window-received-input', observed['sent'] == observed['received'])
        status = session.close_app()
        case.check('original-wayland-window-closed', status == 0
                   and session.events() == {'keys': observed['sent'], 'sent': [], 'closes': 1}
                   and software_toplevel_presented(session.trace(), closed=True)
                   and owned_wayland_window(session.ipc('get_tree'), session.app.pid) is None)
        installed = installed_package_unchanged(state)
        case.add_evidence('native-wayland-installed-final', installed)
        case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
    except DisplayUnavailable:
        unavailable = True
    except (OSError, subprocess.SubprocessError, TimeoutError, ValueError) as error:
        case.add_evidence('wayland-operation-failure', {'error_type': type(error).__name__, 'problem': str(error)[:256]})
        case.check(case.recipe['assertions'][len(case.steps)]['id'], False)
    finally:
        try:
            clean = session.cleanup()
        except (OSError, subprocess.SubprocessError, ValueError):
            clean = False
        case.cleanup = 'clean' if clean else 'retained'
        if not clean:
            case.retained.append({'kind': 'private-wayland-session', 'operation': str(session.runtime), 'reason': 'protocol',
                                  'processes': [process.pid for process in (session.server, session.app)
                                                if process is not None and process.poll() is None]})
    if unavailable:
        if clean:
            case.block('display', {'capability': 'private-wayland-compositor'})
        case.check('private-wayland-display-ready', False)
    case.check('cleanup-complete', clean)
