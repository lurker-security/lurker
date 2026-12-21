"""Collect bounded helper evidence with the macOS native process observer."""

import ctypes
import os
from pathlib import Path
import signal
import subprocess
from threading import Event, Thread
import time

from .macos_helper_events import helper_phase_evidence, project_event, refusal_evidence


class MacHelperObserver:
    def __init__(self, desktop, helper, timeout_seconds, *, controller=None):
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
            raise ValueError('invalid Mac helper observation deadline')
        desktop, helper = Path(desktop), Path(helper)
        if (desktop.name != 'lurker-desktop' or helper.name != 'lurker-helper'
                or desktop.parent != helper.parent or not desktop.is_absolute()
                or desktop != desktop.resolve(strict=True) or helper != helper.resolve(strict=True)):
            raise ValueError('Mac helper observation requires two exact sibling executable paths')
        self.desktop, self.helper = str(desktop), str(helper)
        self.timeout_seconds = timeout_seconds
        self.controller = controller
        self.mark = ctypes.CDLL('/usr/lib/libSystem.B.dylib').mach_absolute_time
        self.mark.argtypes = []
        self.mark.restype = ctypes.c_uint64
        self.events = []
        self.terminal = Event()
        self.invalid = False
        self.finished = False
        self.process = None
        self.control_child = None

    def __enter__(self):
        self.process = subprocess.Popen(
            ['/usr/bin/sudo', '-n', '--', '/usr/bin/perl', '-e', 'alarm shift; exec @ARGV;',
             str(self.timeout_seconds), '/usr/bin/eslogger', '--select', self.desktop,
             '--select', self.helper, *(['--select', self.controller] if self.controller else []), 'exec', 'exit'],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.reader = Thread(target=self.read, daemon=True)
        self.reader.start()
        return self

    def read(self):
        try:
            with self.process.stdout as stream:
                for _ in range(256):
                    line = stream.readline(256 * 1024)
                    if not line:
                        return
                    if not line.endswith(b'\n'):
                        raise ValueError('oversize Mac helper event')
                    event = project_event(line, self.desktop, self.helper, self.controller)
                    if event is not None:
                        self.events.append(event)
                        if event.desktop_exit:
                            self.terminal.set()
                raise ValueError('Mac helper event limit exceeded')
        except (OSError, ValueError):
            self.invalid = True
        finally:
            self.terminal.set()

    def wait_for(self, predicate, seconds):
        deadline = time.monotonic() + seconds
        while not self.invalid and self.process.poll() is None and time.monotonic() < deadline:
            if predicate(self.events.copy()):
                return
            time.sleep(0.05)
        raise ValueError('missing native Mac process event')

    def wait_action(self, desktop_pid, start):
        # The action form dismisses a result dialog. Session queries now run
        # only on request. Require successful exits, including any capability probe.
        def complete(events):
            if self.terminal.is_set():
                raise ValueError('Mac desktop ended during helper operation')
            helpers = [e for e in events if not e.refresh and e.parent and e.parent[0] == desktop_pid
                       and e.time >= start]
            return bool(helpers) and all(any(not e.parent and e.status == 0 and e.process == h.process
                                             and e.time >= h.time for e in events) for h in helpers)

        self.wait_for(complete, 90)
        # Allow the event loop to present the result before sending Escape.
        if self.terminal.wait(0.35):
            raise ValueError('Mac desktop closed before showing its result')
        self.wait_for(complete, 90)

    def control(self, environment):
        if not self.controller:
            raise ValueError('Mac helper control requires a scoped controller')
        start = self.mark()
        self.control_child = child = subprocess.Popen(
            [self.helper, 'capabilities'], env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if child.wait(timeout=10) != 0:
            raise ValueError('Mac helper control failed')

        def completed(events):
            return any(begin.parent and begin.parent[0] == os.getpid() and not begin.refresh
                       and begin.process[0] == child.pid and begin.time >= start
                       and any(end.process == begin.process and end.status == 0 and not end.desktop_exit
                               and end.time > begin.time for end in events) for begin in events)
        self.wait_for(completed, 5)
        return child.pid

    def finish(self, desktop_pid, phases, *, refresh=False, controls=None):
        if not self.terminal.wait(5) or self.process.poll() is not None:
            raise ValueError('Mac helper observer stopped or did not see the desktop exit')
        self.close()
        if self.invalid or self.process.returncode != -signal.SIGTERM:
            raise ValueError('Mac helper observer did not complete normally')
        self.finished = True
        if controls is not None:
            return refusal_evidence(self.events, desktop_pid, os.getpid(), controls)
        return helper_phase_evidence(self.events, desktop_pid, phases, refresh=refresh)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait(timeout=5)
        self.reader.join(timeout=5)
        if self.reader.is_alive():
            raise ValueError('Mac helper observer output stayed open')

    def __exit__(self, error_type, error, traceback):
        try:
            self.close()
        except (OSError, ValueError, subprocess.TimeoutExpired):
            if error is None:
                raise
            error.add_note('Mac helper observer cleanup failed')
