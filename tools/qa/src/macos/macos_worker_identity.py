"""Bind a private FSKit worker to a Darwin audit token, never a bare PID."""

import ctypes as c
import errno
import os
from pathlib import Path
import platform
import signal
import sys

from lurker_lab.common.records import sha256_file
from .macos_guard import trusted_path


class _BSDInfo(c.Structure):
    # proc_bsdinfo from <sys/proc_info.h>, including the real and saved UIDs.
    _fields_ = [(name, c.c_uint32) for name in
                ('flags', 'status', 'xstatus', 'pid', 'ppid', 'uid', 'gid', 'ruid', 'rgid', 'svuid', 'svgid', 'reserved')]
    _fields_ += [('names', c.c_char * 48), ('attributes', c.c_uint32 * 6),
                 ('seconds', c.c_uint64), ('microseconds', c.c_uint64)]


class _AuditToken(c.Structure):
    _fields_ = [('value', c.c_uint32 * 8)]


def arguments(packet):
    """Read only argv from KERN_PROCARGS2. Never log argv or the environment."""
    count = int.from_bytes(packet[:4], sys.byteorder, signed=True)
    path, separator, rest = packet[4:].partition(b'\0')
    if not 1 <= count <= 128 or not path or not separator:
        raise ValueError('invalid native command header')
    parts = rest.lstrip(b'\0').split(b'\0', count)
    if len(parts) != count + 1:
        raise ValueError('incomplete native argument list')
    return [os.fsdecode(arg) for arg in parts[:-1]]


class DarwinProcesses:
    """Use the login account and native task name rights only."""

    def __init__(self, uid):
        if platform.system() != 'Darwin' or not 0 < uid == os.getuid() == os.geteuid():
            raise ValueError('worker observation requires the assigned Mac login')
        self.uid = uid
        self.system = c.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
        self.proc = c.CDLL('/usr/lib/libproc.dylib', use_errno=True)
        self.bsm = c.CDLL('/usr/lib/libbsm.dylib')
        self.task = c.c_uint32.in_dll(self.system, 'mach_task_self_').value
        self.system.task_name_for_pid.argtypes = [c.c_uint32, c.c_int, c.POINTER(c.c_uint32)]
        self.system.task_info.argtypes = [c.c_uint32, c.c_int, c.c_void_p, c.POINTER(c.c_uint32)]
        self.system.mach_port_deallocate.argtypes = [c.c_uint32, c.c_uint32]
        self.system.sysctl.argtypes = [c.POINTER(c.c_int), c.c_uint, c.c_void_p, c.POINTER(c.c_size_t), c.c_void_p, c.c_size_t]
        self.proc.proc_pidinfo.argtypes = [c.c_int, c.c_int, c.c_uint64, c.c_void_p, c.c_int]
        self.proc.proc_listchildpids.argtypes = [c.c_int, c.c_void_p, c.c_int]
        self.proc.proc_pidpath_audittoken.argtypes = [c.POINTER(_AuditToken), c.c_void_p, c.c_uint32]
        self.proc.proc_signal_with_audittoken.argtypes = [c.POINTER(_AuditToken), c.c_int]
        for function in (self.bsm.audit_token_to_pid, self.bsm.audit_token_to_euid, self.bsm.audit_token_to_pidversion):
            function.argtypes = [_AuditToken]

    def token(self, pid):
        port, token, count = c.c_uint32(), _AuditToken(), c.c_uint32(8)
        if self.system.task_name_for_pid(self.task, pid, c.byref(port)) or not port.value:
            raise ValueError('the native worker task name is unavailable')
        try:
            # TASK_AUDIT_TOKEN from <mach/task_info.h>.
            if (self.system.task_info(port, 15, c.byref(token), c.byref(count)) or count.value != 8
                    or self.bsm.audit_token_to_pid(token) != pid or self.bsm.audit_token_to_euid(token) != self.uid
                    or self.bsm.audit_token_to_pidversion(token) <= 0):
                raise ValueError('the native task audit token is unavailable or changed')
            return bytes(token)
        finally:
            self.system.mach_port_deallocate(self.task, port)

    def child(self, parent):
        children = (c.c_int * 2)()
        if self.proc.proc_listchildpids(parent, children, c.sizeof(children)) != 1 or children[0] <= 1:
            raise ValueError('the native monitor does not have one direct child')
        return children[0]

    def info(self, pid):
        info = _BSDInfo()
        c.set_errno(0)
        size = self.proc.proc_pidinfo(pid, 3, 0, c.byref(info), c.sizeof(info))
        if not size and c.get_errno() == errno.ESRCH:
            return None
        if size != c.sizeof(info) or info.pid != pid:
            raise ValueError('native process identity unavailable')
        return info

    def observe(self, pid, expected, executable):
        if type(pid) is not int or not 1 < pid < 2**31 or pid != expected['pid']:
            raise ValueError('native process differs from the session')
        token = self.token(pid)
        info = self.info(pid)
        path = c.create_string_buffer(4096)
        if (info is None or info.status == 5 or not info.seconds or info.microseconds >= 1000000
                or (info.uid, info.ruid, info.svuid) != (self.uid,) * 3
                or expected['birth'] != f'{info.seconds}:{info.microseconds}'
                or self.proc.proc_pidpath_audittoken(_AuditToken.from_buffer_copy(token), path, len(path)) <= 0
                or os.fsdecode(path.value) != executable):
            raise ValueError('native executable, process birth or ownership changed')
        mib = (c.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
        packet = c.create_string_buffer(os.sysconf('SC_ARG_MAX'))
        length = c.c_size_t(len(packet))
        if (self.system.sysctl(mib, 3, packet, c.byref(length), None, 0)
                or length.value > len(packet) or self.token(pid) != token):
            raise ValueError('native command identity unavailable or changed')
        return token, info.ppid, arguments(packet.raw[:length.value])

    def interrupt(self, token):
        # The kernel checks the PID generation in the original task token.
        # Never fall back to signal-by-PID, including on older releases.
        error = self.proc.proc_signal_with_audittoken(_AuditToken.from_buffer_copy(token), signal.SIGKILL)
        if error:
            raise OSError(error, 'Darwin rejected the worker audit token')


def installed_paths(installed, backend):
    if backend not in ('cryfs', 'gocryptfs', 'cryptomator') or installed['layout'] != 'macos':
        raise ValueError('worker requires an installed Mac directory backend')
    app = Path(installed['path']).parents[2]
    helper = 'Contents/Helpers/' + ('lurker-cryptomator' if backend == 'cryptomator' else backend)
    worker = 'Contents/Resources/backends/cryptomator/runtime/bin/java' if backend == 'cryptomator' else helper
    programs = {'Contents/MacOS/lurker', helper, worker}
    if backend == 'cryptomator':
        programs.add('Contents/Resources/backends/cryptomator/lurker-cryptomator')
    for name in sorted(programs):
        record = installed['files'][name]
        if record['mode'] not in {0o555, 0o755} or sha256_file(trusted_path(app / name)) != record['sha256']:
            raise ValueError('installed worker or monitor executable changed')
    return str(app / helper), str(app / worker)


def worker_tokens(native, binding, installed, root):
    """Discover the worker from the verified supervisor's native child list."""
    helper, worker = installed_paths(installed, binding['backend'])
    parent = binding['monitor']['pid']
    monitor, _, argv = native.observe(parent, binding['monitor'], installed['path'])
    command = [installed['path'], '--lurker-folder-supervisor', str(root / binding['name']), helper, 'mount']
    if binding['backend'] == 'cryptomator':
        if not argv or not argv[-1].isascii() or not argv[-1].isdigit() or int(argv[-1]) < 3:
            raise ValueError('the Cryptomator monitor lacks its fence descriptor')
        command.append(argv[-1])
    if argv != command:
        raise ValueError('monitor command does not own this session')
    child = native.child(parent)
    token, ppid, argv = native.observe(child, binding['worker'], worker)
    if binding['backend'] == 'cryptomator':
        # The installed launcher execs the bundled shell script, then the private JVM.
        args = ['--enable-native-access=org.cryptomator.jfuse.linux.amd64,org.cryptomator.jfuse.linux.aarch64,org.cryptomator.jfuse.mac',
                '-Xmx256m', '-Xss5m', '-Dfile.encoding=UTF-8', '--module-path', str(Path(worker).parents[2] / 'mods'),
                '--add-modules', 'ALL-MODULE-PATH', '-m', 'org.lurker.cryptomator/org.lurker.cryptomator.Main', 'mount']
    elif binding['backend'] == 'cryfs':
        args = ['--foreground', '-o', 'backend=fskit']
    else:
        args = ['-fg', '-q', '-passfile', '/dev/stdin']
    expected = [worker, *args, binding['source'], binding['mountpoint']]
    if binding['backend'] == 'cryptomator':
        expected.append('--fenced-mountpoint')
    if (ppid != parent or child != binding['worker']['pid'] or monitor == token or argv != expected
            or native.token(parent) != monitor or native.token(child) != token):
        raise ValueError('native child does not own the mounted test vault')
    return monitor, token
