"""Observe a BSD desktop's execution interval with native kernel tracing."""

import inspect
import json
import os
import platform
import select
import subprocess

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import reject_constant, sha256_file, unique_object
from lurker_lab.common import openbsd_guard
from lurker_lab.suites.netbsd import netbsd_guard
from lurker_lab.suites.packages import pkg_guard
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.desktop.desktop_exec import DesktopAppendExecActivity, DesktopExecActivity
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.packages.pkg_program import administrator_python


def dragonfly_setid_trace_policy():
    """Observe whether the kernel can keep tracing through set-id exec."""
    setting = 'kern.ktrace_suid'
    evidence = {'capability': 'native-setid-exec-trace', 'setting': setting, 'observed': None}
    try:
        path, sha256 = administrator_file('/sbin/sysctl')
        command = subprocess.run([path, '-n', setting], stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                                 env={'PATH': '/sbin:/bin:/usr/sbin:/usr/bin', 'LC_ALL': 'C'})
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return evidence | {'reason': 'native tracing policy is unavailable'}
    evidence['command'] = {'path': path, 'sha256': sha256, 'exit': command.returncode}
    if command.returncode == 0 and not command.stderr and command.stdout in {b'0\n', b'1\n'}:
        evidence['observed'] = int(command.stdout)
    if evidence['observed'] == 0:
        return evidence | {'reason': 'verify the original helper and its wait for the sudo child'}
    if evidence['observed'] == 1:
        return evidence | {'reason': 'native tracing policy permits set-id observation'}
    return evidence | {'reason': 'native tracing policy is unavailable'}


def trace_fields(line, system):
    if system in {'DragonFly', 'OpenBSD'}:
        delimiter = ':' if system == 'DragonFly' else '/'
        combined = line.split(maxsplit=3)
        identity = combined[0].split(delimiter) if combined else []
        fields = identity + combined[1:] if len(identity) == 2 else []
    else:
        fields = line.split(maxsplit=4)
    if len(fields) != 5 or not all(value.isascii() and value.isdecimal() for value in fields[:2]):
        raise ValueError('invalid native trace record or dropped events')
    pid, thread, process, action, value = fields
    return int(pid), int(thread), process, action, value


def trace_records(decoded, system='FreeBSD'):
    records = []
    for line in decoded.splitlines():
        pid, _, process, action, value = trace_fields(line, system)
        if action not in {'CALL', 'RET'}:
            raise ValueError('invalid native trace record or dropped events')
        name, *result = value.split(maxsplit=1)
        records.append((pid, process, action, name.split('(', 1)[0], result))
    return records


def openbsd_trace_lines(decoded):
    """Join OpenBSD kdump's tab-indented pathname continuations."""
    lines = iter(decoded.splitlines())
    for line in lines:
        if line.endswith('\\'):
            _, _, _, action, value = trace_fields(line, 'OpenBSD')
            if action != 'NAMI' or not value.startswith('"'):
                raise ValueError('invalid wrapped native trace record')
            while line.endswith('\\'):
                continuation = next(lines, '')
                if not continuation.startswith('\t'):
                    raise ValueError('invalid wrapped native trace record')
                line = line[:-1] + continuation[1:]
            if not line.endswith('"'):
                raise ValueError('invalid wrapped native trace record')
        yield line


def bsd_exec_paths(decoded, system, *, sudo_children=None):
    """Match pathname lookups to the exec call and verify its return."""
    system_calls, completed, pending, starts, waits = [], [], {}, {}, {}
    success = '0' if system == 'DragonFly' else 'JUSTRETURN'
    lines = openbsd_trace_lines(decoded) if system == 'OpenBSD' else decoded.splitlines()
    for line in lines:
        pid, thread, process, action, value = trace_fields(line, system)
        if action not in {'CALL', 'RET', 'NAMI'}:
            raise ValueError('invalid native trace record or dropped events')
        key = (pid, thread)
        if action == 'NAMI':
            if key in pending and pending[key] is None:
                # The first pathname is the exec target. Further lookups may be for its interpreter.
                pending[key] = value
            continue
        system_calls.append(line)
        if sudo_children is not None and process == 'lurker-helper' and action == 'CALL' and value.startswith('wait4('):
            waits[key] = value[6:].split(',', 1)[0]
        if (system == 'DragonFly' and sudo_children is not None and process == 'lurker-helper'
                and action == 'RET' and value.startswith('wait4 ')):
            target = waits.pop(key, None)
            # DragonFly ends the child's trace at set-ID exec. Only the original
            # helper can reap its child. Match the returned PID to that exact exec.
            for child in list(pending):
                child_pid = child[0]
                if (child in starts and pending[child] == '"/usr/local/bin/sudo"' and child_pid != pid
                        and target in {str(child_pid), hex(child_pid)}
                        and value in {f'wait4 {child_pid}', f'wait4 {child_pid}/{child_pid:#x}'}):
                    sudo_children.append((starts[child], len(system_calls) - 1, pid, child_pid))
                    del pending[child], starts[child]
                    break
        if action == 'CALL':
            if key in pending:
                raise ValueError('unfinished native exec syscall')
            if value.startswith(('execve(', 'fexecve(')):
                pending[key] = None
                if system == 'DragonFly' and process == 'lurker-helper' and value.startswith('execve('):
                    starts[key] = len(system_calls) - 1
        elif value.startswith(('execve ', 'fexecve ')):
            finished = value in {'execve ' + success, 'fexecve ' + success}
            if system == 'DragonFly' and finished and thread == 1 and key not in pending:
                # On success DragonFly can return on thread 1 of the same process.
                matches = [original for original in pending if original[0] == pid]
                if len(matches) == 1:
                    key = matches[0]
            if key not in pending:
                raise ValueError('unpaired native exec return')
            path = pending.pop(key)
            starts.pop(key, None)
            if finished:
                completed.append((len(system_calls) - 1, pid, process, path))
    if pending:
        raise ValueError('unfinished native exec syscall')
    return '\n'.join(system_calls), completed


def freebsd_mismatch_interval(decoded, application, shell, helper):
    syscalls, executions = bsd_exec_paths(decoded, 'FreeBSD')
    proof = trace_interval(syscalls, application)
    expected = [('sh', '"' + shell + '"'), ('lurker-helper', '"' + helper + '"')] * 2
    if [(name, path) for _, _, name, path in executions] != expected:
        raise ValueError('native helper control executed a different pathname')
    return proof | {'installed_helper_paths_verified': True}


def bsd_storage_interval(decoded, application, markers, helper, system, marker, *, verify_sudo=False):
    from bisect import bisect_right

    if verify_sudo and system != 'DragonFly':
        raise ValueError('only DragonFly has this trace boundary')
    children = [] if verify_sudo else None
    syscalls, executions = bsd_exec_paths(decoded, system, sudo_children=children)
    records = trace_records(syscalls, system)
    exit_call = '_exit' if system == 'FreeBSD' else 'exit'
    terminals = {}
    for index, (pid, _, action, syscall, _) in enumerate(records):
        if (action, syscall) == ('CALL', exit_call):
            terminals.setdefault(pid, []).append(index)
    desktop_exits = [index for index in terminals.get(application, ()) if records[index][1] == 'lurker-desktop']
    if len(desktop_exits) != 1:
        raise ValueError('native trace must identify one exit for the original desktop')
    desktop_exit = desktop_exits[0]

    def exits_in_phase(pid, start, end):
        # Choose the first exit after this exec. The OS can later reuse the PID.
        exits = terminals.get(pid, ())
        next_exit = bisect_right(exits, start)
        return next_exit < len(exits) and exits[next_exit] < end

    marker_exec = (marker.rsplit('/', 1)[-1], '"' + marker + '"')
    marker_pids = {pid for _, pid in markers}
    boundaries = [(index, pid) for index, pid, name, path in executions
                  if pid in marker_pids and (name, path) == marker_exec]
    if ([pid for _, pid in boundaries] != [pid for _, pid in markers]
            or any(not exits_in_phase(pid, index, desktop_exit) for index, pid in boundaries)):
        raise ValueError('native trace is missing an original phase marker')
    if any(pid == application for _, pid, _, _ in executions):
        raise ValueError('the original desktop changed executable during tracing')
    helper_path = '"' + helper + '"'
    helpers = [(index, pid, name, path) for index, pid, name, path in executions
               if name == 'lurker-helper' or path == helper_path]
    counts = []
    ends = [start for start, _ in boundaries[1:]] + ([desktop_exit] if boundaries else [])
    for (name, _), (start, _), end in zip(markers, boundaries, ends, strict=True):
        phase = [(index, pid) for index, pid, command, path in helpers if start < index < end
                 and (command, path) == ('lurker-helper', helper_path)]
        if len(phase) > 16:
            raise ValueError(f'{name} exceeded 16 installed helper executions')
        if any(not exits_in_phase(pid, index, end) for index, pid in phase):
            raise ValueError(f'an installed helper exit was missing before the end of {name}')
        count = {'name': name, 'executions': len(phase)}
        if verify_sudo:
            children_in_phase = [row for row in children if start < row[0] < row[1] < end]
            if not 1 <= len(children_in_phase) <= 16:
                raise ValueError('missing or excessive sudo children in ' + name)
            for called, waited, parent, child in children_in_phase:
                if (child == application or not any(pid == parent and index < called
                        and not exits_in_phase(pid, index, waited) for index, pid in phase)):
                    raise ValueError('sudo child does not belong to an active installed helper')
            count['sudo_children_reaped'] = len(children_in_phase)
        counts.append(count)
    if verify_sudo and sum(phase['sudo_children_reaped'] for phase in counts) != len(children):
        raise ValueError('sudo child crossed a phase boundary')
    if sum(phase['executions'] for phase in counts) != len(helpers):
        raise ValueError('unexpected native helper execution or pathname')
    return {'phases': counts, 'original_processes_exited': True, 'application_exit_traced': True}


def trace_interval(decoded, application):
    """Admit only two inherited helper controls around a closed FreeBSD desktop."""
    records = trace_records(decoded)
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


def separate_trace_interval(before, decoded, after, application, system):
    """Verify the separate BSD control files and the original desktop trace."""
    control_pids = set()
    success = ['0'] if system == 'DragonFly' else ['JUSTRETURN']
    for control in (before, after):
        records = trace_records(control, system)
        executions = [(pid, process, name) for pid, process, action, name, _ in records
                      if action == 'CALL' and 'execve' in name]
        completed = [(pid, process) for pid, process, action, name, value in records
                     if (action, name, value) == ('RET', 'execve', success)]
        if (len(executions) != 2 or [(process, name) for _, process, name in executions] !=
                [('ktrace', 'execve'), ('sh', 'execve')]):
            raise ValueError('unexpected execution or missing BSD helper control')
        shell, helper = (row[0] for row in executions)
        required_exits = {(shell, 'sh'), (helper, 'lurker-helper')}
        exits = {(pid, process) for pid, process, action, name, _ in records
                 if (action, name) == ('CALL', 'exit')}
        if (len(required_exits & exits) != 2 or shell == helper or application in (shell, helper)
                or control_pids.intersection({shell, helper}) or completed != [(shell, 'sh'), (helper, 'lurker-helper')]):
            raise ValueError('BSD helper control did not execute and exit')
        control_pids.update((shell, helper))
    records = trace_records(decoded, system)
    if (any(pid != application or (action == 'CALL' and 'execve' in name)
            for pid, _, action, name, _ in records)
            or not any((action, name) == ('CALL', 'exit') for _, _, action, name, _ in records)):
        raise ValueError('BSD trace does not cover only the original desktop through exit')
    return {'application_records': len(records), 'application_exit_traced': True, 'control_executions': 2}


def sysctl_process_executable(pid, system):
    import ctypes
    from pathlib import Path

    if system == 'NetBSD':
        library = str(root_path(Path('/usr/lib/libc.so').resolve(strict=True)))
        # CTL_KERN, KERN_PROC_ARGS, PID, KERN_PROC_PATHNAME.
        mib = (ctypes.c_int * 4)(1, 48, pid, 5)
    else:
        library = None
        # CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, PID.
        mib = (ctypes.c_int * 4)(1, 14, 9, pid)
    native = ctypes.CDLL(library, use_errno=True).sysctl
    native.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                       ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    native.restype = ctypes.c_int
    value = ctypes.create_string_buffer(4096)
    size = ctypes.c_size_t(len(value))
    if native(mib, len(mib), value, ctypes.byref(size), None, 0) != 0 or not 1 < size.value <= len(value):
        raise ValueError('BSD desktop executable pathname is unavailable')
    return value.value.decode('ascii')


def openbsd_text_matches(decoded, pid, path, inode):
    lines = decoded.splitlines()
    if not lines or lines[0].split() != ['USER', 'CMD', 'PID', 'FD', 'MOUNT', 'INUM', 'MODE', 'R/W', 'SZ|DV', 'NAME']:
        return False
    entries = [row.split() for row in lines[1:]]
    matches = [entry for entry in entries if len(entry) == 10 and entry[2:4] == [pid, 'text']
               and entry[5] == str(inode) and entry[-1] == path]
    return len(matches) == 1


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

    prefix = '/srv/build/lurker/protected/lab'
    environment = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'TZ': 'UTC'}
    data = load_json(sys.stdin.buffer.readline(4097))
    if platform.system() != TRACE_SYSTEM or set(data) != {'lock', 'application', 'parent', 'birth', 'desktop', 'helper', 'activity'}:
        raise ValueError('invalid native desktop record')
    activity = data['activity']
    if not isinstance(activity, str) or activity not in TRACE_ACTIVITIES:
        raise ValueError('invalid native desktop trace activity')
    phases = TRACE_ACTIVITIES[activity]
    limit = (64 if phases else 16) * 1024**2
    owner = guard_owner(data['lock'])
    if os.environ.get('SUDO_UID') != str(owner['uid']) or any(
            type(data[field]) is not int or not 1 < data[field] < 2**31 for field in ('application', 'parent')):
        raise ValueError('native desktop owner differs from the machine lock')
    separate = TRACE_SYSTEM != 'FreeBSD'
    split_files = separate or bool(phases)
    netbsd = TRACE_SYSTEM == 'NetBSD'
    openbsd = TRACE_SYSTEM == 'OpenBSD'
    base_single = not (netbsd or openbsd)
    bin_root = '/usr/pkg/bin' if netbsd else '/usr/local/bin'
    app = root_path(bin_root + '/lurker-desktop', single=True)
    helper = root_path(bin_root + '/lurker-helper', single=True)
    ktrace = root_path('/usr/bin/ktrace', single=base_single)
    kdump = root_path('/usr/bin/kdump', single=base_single)
    ps = root_path('/bin/ps', single=base_single)
    shell = root_path('/bin/sh', single=base_single)
    marker = root_path('/bin/echo', single=base_single) if phases else None

    def command(*argv):
        value = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=environment, timeout=15)
        if value.returncode != 0 or value.stderr:
            raise ValueError('native desktop trace command failed: ' + Path(argv[0]).name)
        return value.stdout

    def verify_sudo_boundary():
        if TRACE_SYSTEM != 'DragonFly' or not phases:
            return False
        policy = command(root_path('/sbin/sysctl'), '-n', 'kern.ktrace_suid')
        if policy == b'1\n':
            return False
        sudo = root_path('/usr/local/bin/sudo')
        if policy != b'0\n' or not sudo.stat().st_mode & 0o4000:
            raise ValueError('cannot verify the native sudo tracing policy')
        return True

    def same_binary():
        return sha256_file(app) == data['desktop'] and sha256_file(helper) == data['helper']

    def verify_application():
        pid = str(data['application'])
        line = command(ps, '-p', pid, '-o', 'ppid=', '-o', 'uid=', '-o', 'lstart=').decode('ascii').strip().split(maxsplit=2)
        if openbsd:
            fstat = root_path('/usr/bin/fstat')
            files = command(fstat, '-p', pid, app).decode('ascii')
            executable_matches = openbsd_text_matches(files, pid, str(app), app.stat().st_ino)
        elif separate:
            executable_matches = sysctl_process_executable(data['application'], TRACE_SYSTEM) == str(app)
        else:
            procstat = root_path('/usr/bin/procstat')
            executable = command(procstat, '-b', '-h', pid).decode('ascii').splitlines()
            executable_matches = (len(executable) == 1 and executable[0].split()[0] == pid
                                  and executable[0].split()[-1] == str(app))
        if (line != [str(data['parent']), str(owner['uid']), data['birth']]
                or not executable_matches or not same_binary()):
            raise ValueError('protected application process or package bytes changed')

    trace_points = 'cn' if phases or not separate else 'c'

    def control(target):
        # The nested shell proves that the native trace captures a descendant's exec.
        value = command(ktrace, '-a', '-i', '-t', trace_points, '-f', target, shell, '-c',
                        str(helper) + ' capabilities & wait $!')
        if not isinstance(load_json(value), dict):
            raise ValueError('installed helper control did not complete')

    def phase_marker(target):
        with subprocess.Popen([ktrace, '-a', '-t', trace_points, '-f', target, marker], env=environment,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
            try:
                if child.wait(timeout=10) != 0:
                    raise ValueError('native desktop phase marker failed')
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            return child.pid

    def decode(path):
        if not 0 < path.stat().st_size < limit:
            raise ValueError('native trace exceeds its allowed size')
        if openbsd:
            # Friendly syscall decoding can add unprefixed argument lines.
            options = ('-H', '-n', '-t', trace_points)
        else:
            options = ('-H',) if not separate else ()
        return command(kdump, *options, '-f', path).decode('ascii')

    try:
        verify_application()
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'state': 'failed', 'resources_closed': True, 'retirement': None, 'unexpected_executions': None,
                'reason': 'native desktop identity could not be verified'}
    proof = None
    complete = False
    reason = 'desktop exit was not reported before trace retirement'
    trace_prefix = 'storage-trace.' if phases else 's07-trace.'
    directory = Path(tempfile.mkdtemp(prefix=trace_prefix + owner['token'] + '.', dir=root_path(prefix, directory=True)))
    trace = directory / 'events'
    # Sequential NetBSD traces to the same file can overwrite prior records.
    before, after = (directory / 'before', directory / 'after') if split_files else (trace, trace)
    paths = (before, trace, after) if split_files else (trace,)
    markers = []
    trace_bytes = 0
    try:
        for path in paths:
            path.touch(mode=0o600, exist_ok=False)
        verify_sudo = verify_sudo_boundary()
        control(before)
        verify_application()
        command(ktrace, '-a', '-i', '-d', '-t', trace_points, '-f', trace, '-p', str(data['application']))
        verify_application()
        print('{"state":"ready"}', flush=True)
        deadline = time.monotonic() + (STORAGE_TIMEOUT + 60 if phases else 150)
        while trace.stat().st_size < limit and time.monotonic() < deadline:
            if select.select([sys.stdin.buffer], [], [], 0.1)[0]:
                request = sys.stdin.buffer.readline(64)
                if request == b'finish\n':
                    command(ktrace, '-c', '-t', trace_points, '-f', trace)
                    guard_owner(owner)
                    control(after)
                    if not same_binary():
                        raise ValueError('installed package changed during native observation')
                    if phases:
                        expected = [('sh', '"' + str(shell) + '"'), ('lurker-helper', '"' + str(helper) + '"')]
                        controls = [bsd_exec_paths(decode(path), TRACE_SYSTEM)[1] for path in (before, after)]
                        if any([(name, path) for _, _, name, path in events] != expected for events in controls):
                            raise ValueError('native helper control executed a different pathname')
                        if verify_sudo_boundary() != verify_sudo:
                            raise ValueError('native tracing policy changed during the test')
                        proof = bsd_storage_interval(decode(trace), data['application'], markers, str(helper),
                                                     TRACE_SYSTEM, str(marker), verify_sudo=verify_sudo)
                        proof.update(control_executions=2, installed_helper_paths_verified=True)
                        complete = len(markers) == len(phases) and all(phase['executions'] for phase in proof['phases'])
                        if not complete:
                            reason = 'native desktop phase sequence or helper activity is incomplete'
                    elif separate:
                        proof = separate_trace_interval(decode(before), decode(trace), decode(after),
                                                        data['application'], TRACE_SYSTEM)
                        complete = True
                    else:
                        proof = freebsd_mismatch_interval(decode(trace), data['application'], str(shell), str(helper))
                        complete = True
                    break
                if len(markers) >= len(phases) or request != (phases[len(markers)] + '\n').encode('ascii'):
                    break
                phase = phases[len(markers)]
                markers.append((phase, phase_marker(trace)))
                print(json.dumps({'state': 'phase', 'phase': phase}), flush=True)
        else:
            reason = ('native desktop trace reached its file size limit' if trace.stat().st_size >= limit
                      else 'native desktop trace exceeded its deadline')
    except ValueError as error:
        reason = str(error)
    except (OSError, subprocess.SubprocessError):
        reason = 'native desktop trace input or execution failed'
    finally:
        if trace.exists():
            trace_bytes = trace.stat().st_size
        for path in paths:
            if path.exists():
                command(ktrace, '-c', '-t', trace_points, '-f', path)
                root_path(path, single=True).unlink()
        directory.rmdir()
    result = {'state': 'completed' if complete else 'failed', 'resources_closed': proof is not None, 'retirement': proof,
              'unexpected_executions': 0 if proof else None, 'trace_retired': True, 'reason': 'ok' if complete else reason}
    if phases:
        result.update(trace_bytes=trace_bytes, trace_limit_bytes=limit)
    return result


def root_source(system):
    from ..desktop.x11_desktop import storage_timeout

    if system == 'NetBSD':
        guards = (netbsd_guard.root_path, netbsd_guard.boot_identity, netbsd_guard.guard_owner)
    elif system == 'OpenBSD':
        guards = (openbsd_guard.root_path, openbsd_guard.boot_identity, openbsd_guard.guard_owner)
    elif system in {'FreeBSD', 'DragonFly'}:
        guards = (pkg_guard.root_path, pkg_guard.boot_fields, pkg_guard.boot_matches, pkg_guard.guard_owner)
    else:
        raise ValueError('desktop tracing requires a supported native BSD')
    functions = (unique_object, reject_constant, load_json, sha256_file, *guards,
                 trace_fields, trace_records, openbsd_trace_lines, bsd_exec_paths, freebsd_mismatch_interval,
                 bsd_storage_interval, trace_interval, separate_trace_interval,
                 sysctl_process_executable, openbsd_text_matches, root_trace)
    activities = {'': (), 'storage': DesktopExecActivity.PHASES, 'handoff': DesktopAppendExecActivity.PHASES}
    return (f'import hashlib,json,sys\nfrom pathlib import Path\nTRACE_SYSTEM={system!r}\nTRACE_ACTIVITIES={activities!r}\n'
            + f'STORAGE_TIMEOUT={storage_timeout(system)}\n'
            + '\n'.join(inspect.getsource(function) for function in functions)
            + '\nprint(json.dumps(root_trace()), flush=True)\n')


class BSDDesktopTrace:
    def __init__(self, owner, application, desktop_sha256, helper_sha256, *, activity=''):
        self.process = None
        self.identity = None
        self.ready = False
        self.closed = False
        self.failure = None
        self.record = {'lock': owner, 'application': application.pid, 'parent': os.getpid(),
                       'birth': process_identity(application.pid, 'UTC'), 'desktop': desktop_sha256, 'helper': helper_sha256,
                       'activity': activity}

    def start(self):
        system = platform.system()
        netbsd = system == 'NetBSD'
        if netbsd:
            # The native sudo package grants execution without login-user read access.
            sudo = str(netbsd_guard.root_path('/usr/pkg/bin/sudo', single=True))
            if not os.access(sudo, os.X_OK):
                raise ValueError('NetBSD administrator launcher is not executable')
            python = netbsd_guard.administrator_python()
        else:
            sudo, _ = administrator_file('/usr/local/bin/sudo')
            python = openbsd_guard.administrator_python() if system == 'OpenBSD' else administrator_python()
        self.process = subprocess.Popen([sudo, '-n', '--', python, '-I', '-S', '-B', '-c', root_source(system)],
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

    def phase(self, name):
        if not self.ready or self.closed or name not in DesktopExecActivity.PHASES:
            raise ValueError('invalid BSD desktop trace phase')
        self.process.stdin.write((name + '\n').encode('ascii'))
        self.process.stdin.flush()
        if (not select.select([self.process.stdout], [], [], 15)[0]
                or json.loads(self.process.stdout.readline(4097)) != {'state': 'phase', 'phase': name}):
            raise ValueError('native desktop trace phase was not acknowledged')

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
