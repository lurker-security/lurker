"""Read-only Mac login, TCC and Endpoint Security checks. Never start Lurker."""

import json
import os
import platform
import select
import subprocess
import time

from .macos_helper_events import project_event
from .macos_window_server import MacWindowServer


CONTROL = '/usr/bin/true'


def observed_exit(stream, pid, start):
    data = b''
    while len(data) < 256 * 1024 and time.monotonic() < start + 4:
        if not select.select([stream], [], [], 0.2)[0]:
            continue
        block = os.read(stream.fileno(), 16384)
        if not block:
            return False
        data += block
        while b'\n' in data:
            line, data = data.split(b'\n', 1)
            event = project_event(line, CONTROL, None)
            if event and event.desktop_exit and event.process[0] == pid and event.status == 0:
                return True
    return False


def observer_ready():
    # Use the same non-interactive observer as the suite, limited to true exits.
    command = ['/usr/bin/sudo', '-n', '--', '/usr/bin/perl', '-e', 'alarm shift; exec @ARGV;',
               '7', '/usr/bin/eslogger', '--select', CONTROL, 'exit']
    with subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as observer:
        try:
            time.sleep(0.5)
            if observer.poll() is not None:
                return False
            with subprocess.Popen([CONTROL], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as control:
                return control.wait(timeout=2) == 0 and observed_exit(observer.stdout, control.pid, time.monotonic())
        finally:
            if observer.poll() is None:
                observer.terminate()
            observer.wait(timeout=5)


def capabilities(server):
    uid = os.getuid()
    session = server.readiness(uid)
    domain = subprocess.run(['/bin/launchctl', 'print', 'gui/' + str(uid)], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    try:
        observed = observer_ready()
    except (OSError, ValueError, subprocess.SubprocessError):
        observed = False
    return {'login_uid': uid, 'gui_domain': domain.returncode == 0, 'session_problem': session,
            'accessibility': server.trusted(), 'post_events': server.post_approved(),
            'input_monitoring': server.listen_approved(), 'sudo_eslogger_control_exit': observed}


def main():
    if platform.system() != 'Darwin' or not 0 < os.getuid() == os.geteuid():
        raise SystemExit('Use the native Mac worker login and interpreter.')
    results = capabilities(MacWindowServer())
    print(json.dumps(results, sort_keys=True))
    return 0 if results['session_problem'] is None and all(
        value is True for name, value in results.items() if name not in {'session_problem', 'login_uid'}) else 1


if __name__ == '__main__':
    raise SystemExit(main())
