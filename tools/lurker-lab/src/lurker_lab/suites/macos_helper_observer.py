"""Collect bounded helper evidence with the macOS native process observer."""

import ctypes
from pathlib import Path
import signal
import subprocess
from threading import Event, Thread

from .macos_helper_events import helper_phase_evidence, project_event


class MacHelperObserver:
    def __init__(self, desktop, helper, timeout_seconds):
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
            raise ValueError('invalid Mac helper observation deadline')
        desktop, helper = Path(desktop), Path(helper)
        if (desktop.name != 'lurker-desktop' or helper.name != 'lurker-helper'
                or desktop.parent != helper.parent or not desktop.is_absolute()
                or desktop != desktop.resolve(strict=True) or helper != helper.resolve(strict=True)):
            raise ValueError('Mac helper observation requires two exact sibling executable paths')
        self.desktop, self.helper = str(desktop), str(helper)
        self.timeout_seconds = timeout_seconds
        self.mark = ctypes.CDLL('/usr/lib/libSystem.B.dylib').mach_absolute_time
        self.mark.argtypes = []
        self.mark.restype = ctypes.c_uint64
        self.events = []
        self.terminal = Event()
        self.invalid = False
        self.process = None

    def __enter__(self):
        self.process = subprocess.Popen(
            ['/usr/bin/sudo', '-n', '--', '/usr/bin/perl', '-e', 'alarm shift; exec @ARGV;',
             str(self.timeout_seconds), '/usr/bin/eslogger', '--select', self.desktop,
             '--select', self.helper, 'exec', 'exit'],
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
                    event = project_event(line, self.desktop, self.helper)
                    if event is not None:
                        self.events.append(event)
                        if event.desktop_exit:
                            self.terminal.set()
                raise ValueError('Mac helper event limit exceeded')
        except (OSError, ValueError):
            self.invalid = True
        finally:
            self.terminal.set()

    def finish(self, desktop_pid, phases):
        if not self.terminal.wait(5) or self.process.poll() is not None:
            raise ValueError('Mac helper observer stopped or did not see the desktop exit')
        self.close()
        if self.invalid or self.process.returncode != -signal.SIGTERM:
            raise ValueError('Mac helper observer did not complete normally')
        return helper_phase_evidence(self.events, desktop_pid, phases)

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
