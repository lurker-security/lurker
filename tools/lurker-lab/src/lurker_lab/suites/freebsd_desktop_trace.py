"""Observe a FreeBSD desktop's execution interval with native kernel tracing."""

import inspect
import json
import os
import select
import subprocess

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import reject_constant, sha256_file, unique_object
from .bundles import load_json
from .pkg_guard import boot_fields, boot_matches, guard_owner, root_path
from .pkg_inputs import administrator_file
from .pkg_program import administrator_python


def trace_interval(decoded, application):
    """Admit only two inherited helper controls around a closed desktop."""
    records = []
    for line in decoded.splitlines():
        fields = line.split(maxsplit=5)
        if (len(fields) < 5 or not all(value.isascii() and value.isdecimal() for value in fields[:2])
                or fields[3] not in {'CALL', 'RET'}):
            raise ValueError('invalid native trace record or dropped events')
        pid, _, process, action, name = fields[:5]
        records.append((int(pid), process, action, name.split('(', 1)[0], fields[5:]))
    executions = [(index, pid, process) for index, (pid, process, action, name, _) in enumerate(records)
                  if action == 'CALL' and 'execve' in name]
    controls = [(index, pid) for index, (pid, process, action, name, value) in enumerate(records)
                if (process, action, name, value) == ('lurker-helper', 'RET', 'execve', ['JUSTRETURN'])]
    if ([process for _, _, process in executions] != ['ktrace', 'sh', 'ktrace', 'sh'] or len(controls) != 2
            or len({pid for _, pid, _ in executions}) != 4 or application in {pid for _, pid, _ in executions}
            or [executions[index][1] for index in (1, 3)] != [pid for _, pid in controls]):
        raise ValueError('unexpected execution or missing native helper control')
    first_shell = executions[0][1]
    second_control = executions[2][0]
    first_close = [index for index, (pid, process, action, name, _) in enumerate(records[:second_control])
                   if (pid, process, action, name) == (first_shell, 'sh', 'CALL', '_exit')]
    if (len(first_close) != 1 or not executions[1][0] < controls[0][0] < first_close[0]
            or executions[3][0] >= controls[1][0]):
        raise ValueError('the first trace control did not close before the desktop interval')
    body = records[first_close[0] + 1:second_control]
    # The next ktrace process can record the return from enabling its own trace.
    # This is the syscall immediately before that same process executes its shell.
    if body and body[-1][:4] == (executions[2][1], 'ktrace', 'RET', 'ktrace'):
        body.pop()
    if (not body or any(pid != application for pid, *_ in body)
            or not any(action == 'CALL' and name == '_exit' for _, _, action, name, _ in body)):
        raise ValueError('the trace does not cover the original desktop through exit')
    return {'application_records': len(body), 'application_exit_traced': True, 'control_executions': 2}


def root_trace():
    """Run through the protected interpreter with a pipe back to the desktop owner."""
    import json
    import os
    from pathlib import Path
    import platform
    import select
    import subprocess
    import sys
    import tempfile
    import time

    limit = 16 * 1024**2
    prefix = '/var/db/lurker-lab'
    environment = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'TZ': 'UTC'}
    data = load_json(sys.stdin.buffer.readline(4097))
    if platform.system() != 'FreeBSD' or set(data) != {'lock', 'application', 'parent', 'birth', 'desktop', 'helper'}:
        raise ValueError('invalid native desktop record')
    owner = guard_owner(data['lock'])
    if os.environ.get('SUDO_UID') != str(owner['uid']) or any(
            type(data[field]) is not int or not 1 < data[field] < 2**31 for field in ('application', 'parent')):
        raise ValueError('native desktop owner differs from the machine lock')
    app = root_path('/usr/local/bin/lurker-desktop', single=True)
    helper = root_path('/usr/local/bin/lurker-helper', single=True)
    ktrace = root_path('/usr/bin/ktrace', single=True)
    kdump = root_path('/usr/bin/kdump', single=True)
    ps = root_path('/bin/ps', single=True)
    procstat = root_path('/usr/bin/procstat')
    shell = root_path('/bin/sh', single=True)

    def command(*argv):
        value = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=environment, timeout=15)
        if value.returncode != 0 or value.stderr:
            raise ValueError('native desktop trace command failed: ' + Path(argv[0]).name)
        return value.stdout

    def same_binary():
        return sha256_file(app) == data['desktop'] and sha256_file(helper) == data['helper']

    def verify_application():
        pid = str(data['application'])
        line = command(ps, '-p', pid, '-o', 'ppid=', '-o', 'uid=', '-o', 'lstart=').decode('ascii').strip().split(maxsplit=2)
        executable = command(procstat, '-b', '-h', pid).decode('ascii').splitlines()
        if (line != [str(data['parent']), str(owner['uid']), data['birth']] or len(executable) != 1
                or executable[0].split()[0] != pid or executable[0].split()[-1] != str(app) or not same_binary()):
            raise ValueError('protected application process or package bytes changed')

    def control():
        # The nested shell proves that the same trace captures a descendant's exec.
        value = command(ktrace, '-a', '-i', '-t', 'c', '-f', trace, shell, '-c',
                        '/usr/local/bin/lurker-helper capabilities & wait $!')
        if not isinstance(load_json(value), dict):
            raise ValueError('installed helper control did not complete')

    try:
        verify_application()
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'state': 'failed', 'resources_closed': True, 'retirement': None, 'unexpected_executions': None,
                'reason': 'native desktop identity could not be verified'}
    proof = None
    reason = 'desktop exit was not reported before trace retirement'
    directory = Path(tempfile.mkdtemp(prefix='s07-trace.' + owner['token'] + '.', dir=root_path(prefix, directory=True)))
    trace = directory / 'events'
    trace.touch(mode=0o600, exist_ok=False)
    try:
        control()
        verify_application()
        command(ktrace, '-a', '-i', '-d', '-t', 'c', '-f', trace, '-p', str(data['application']))
        verify_application()
        print('{"state":"ready"}', flush=True)
        deadline = time.monotonic() + 150
        while trace.stat().st_size < limit and time.monotonic() < deadline:
            if select.select([sys.stdin.buffer], [], [], 0.1)[0]:
                if sys.stdin.buffer.readline(16) == b'finish\n':
                    command(ktrace, '-c', '-t', 'c', '-f', trace)
                    guard_owner(owner)
                    control()
                    if not 0 < trace.stat().st_size < limit or not same_binary():
                        raise ValueError('native trace or installed package exceeds its allowed state')
                    proof = trace_interval(command(kdump, '-H', '-f', trace).decode('ascii'), data['application'])
                break
    except ValueError as error:
        reason = str(error)
    except (OSError, subprocess.SubprocessError):
        reason = 'native desktop trace input or execution failed'
    finally:
        command(ktrace, '-c', '-t', 'c', '-f', trace)
        root_path(trace, single=True).unlink()
        directory.rmdir()
    return {'state': 'completed' if proof else 'failed', 'resources_closed': proof is not None, 'retirement': proof,
            'unexpected_executions': 0 if proof else None, 'trace_retired': True, 'reason': 'ok' if proof else reason}


ROOT_SOURCE = '\n'.join(inspect.getsource(function) for function in (
    unique_object, reject_constant, load_json, sha256_file, root_path, boot_fields, boot_matches, guard_owner,
    trace_interval, root_trace))
ROOT_SOURCE = ('import hashlib,json,sys\nfrom pathlib import Path\n' + ROOT_SOURCE +
               '\nprint(json.dumps(root_trace()), flush=True)\n')


class FreeBSDDesktopTrace:
    def __init__(self, owner, application, desktop_sha256, helper_sha256):
        self.process = None
        self.identity = None
        self.ready = False
        self.closed = False
        self.failure = None
        self.record = {'lock': owner, 'application': application.pid, 'parent': os.getpid(),
                       'birth': process_identity(application.pid, 'UTC'), 'desktop': desktop_sha256, 'helper': helper_sha256}

    def start(self):
        sudo, _ = administrator_file('/usr/local/bin/sudo')
        self.process = subprocess.Popen([sudo, '-n', '--', administrator_python(), '-I', '-S', '-B', '-c', ROOT_SOURCE],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.identity = {'pid': self.process.pid, 'signature': process_identity(self.process.pid, 'UTC'), 'signature_tz': 'UTC'}
        self.process.stdin.write((json.dumps(self.record, separators=(',', ':')) + '\n').encode('utf-8'))
        self.process.stdin.flush()
        if not select.select([self.process.stdout], [], [], 30)[0]:
            raise ValueError('native trace observer did not start')
        response = json.loads(self.process.stdout.readline(4097))
        if response != {'state': 'ready'}:
            self.failure = response
            raise ValueError('native trace admission failed')
        self.ready = True

    def finish(self, observed_exit):
        if self.process is None:
            self.closed = True
            return None
        data, _ = self.process.communicate(input=b'finish\n' if self.ready and observed_exit else None, timeout=40)
        if self.process.returncode != 0 or len(data) > 4096:
            return None
        value = self.failure if self.failure is not None else json.loads(data)
        self.closed = value.get('resources_closed') is True
        return value
