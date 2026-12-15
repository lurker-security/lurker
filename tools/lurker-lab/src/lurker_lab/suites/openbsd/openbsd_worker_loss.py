"""Authorize the OpenBSD R03 fault using only the original CryFS session."""

from importlib.resources import files
import inspect

from lurker_lab.common.records import json_bytes, reject_constant, unique_object

from lurker_lab.suites.bsd.bsd_process_exit import bsd_process_matches, observe_bsd_sigkill
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_worker_loss import BSDWorkerLoss, bound_worker_session, private_session_directory, private_session_record
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.directories.directory_preferences import registered_native_mount_matches
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.openbsd_guard import boot_identity, guard_owner, root_path
from .openbsd_mount import observe_openbsd_mount
from .openbsd_plain_ffs import OPENBSD_PLAIN_FFS_BASE
from .openbsd_preferences_observer import bsd_preferences_paths, openbsd_preferences_paths
from lurker_lab.suites.planning.qualification_scope import bsd_macos_worker_loss_keys


R03_KEY, = bsd_macos_worker_loss_keys('openbsd')


def openbsd_worker_loss_binding(request):
    import hashlib
    import os
    import re
    from pathlib import Path

    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action', 'binding'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('bind', 'interrupt', 'archive')):
        raise ValueError('OpenBSD R03 requires a fixed fault request')
    owner = guard_owner(request['lock'])
    transaction = hashlib.sha256((owner['token'] + R03_KEY).encode()).hexdigest()[:32]
    if request['transaction'] != transaction:
        raise ValueError('OpenBSD R03 requires the assigned case transaction')
    fixture = root_path(Path(OPENBSD_PLAIN_FFS_BASE) / transaction, directory=True)
    ready = load_json(bounded_regular_file(root_path(fixture / 'journal' / 'ready.json', single=True), 65536))
    vault, point = openbsd_preferences_paths(transaction)
    if (ready.get('transaction') != transaction or ready.get('status') != 'ready'
            or ready['directory']['path'] != str(vault.parent) or ready['payload']['path'] != str(point.parent)):
        raise ValueError('OpenBSD R03 requires its original backing and payload directories')

    runtime = Path(f'/var/run/lurker-folders-{owner["uid"]}')
    info = vault.lstat()
    if (vault.is_symlink() or not vault.is_dir() or vault.resolve(strict=True) != vault
            or info.st_dev != ready['directory']['device']
            or info.st_uid != owner['uid'] or info.st_mode & 0o077):
        raise ValueError('OpenBSD R03 requires the original private ciphertext directory')
    cipher = {'device': info.st_dev, 'inode': info.st_ino}
    original = request['binding']
    archived = None
    if request['action'] == 'archive':
        if (not isinstance(original, dict) or not isinstance(original.get('name'), str)
                or re.fullmatch(r'session-[1-9][0-9]{0,9}-[0-9]{1,39}', original['name']) is None):
            raise ValueError('OpenBSD R03 requires the original session name for archive verification')
        archived = original['name']
        if os.path.lexists(runtime / archived):
            raise ValueError('OpenBSD R03 original live session remains')
    binding = bound_worker_session(runtime, 0, vault, point, 'cryfs', cipher, archived=archived)
    if request['action'] != 'bind' and original != binding:
        raise ValueError('OpenBSD R03 session or process identity changed')
    if archived is None:
        record = private_session_record(runtime / binding['name'] / 'session.json', 0)
        mount = observe_openbsd_mount({'schema': 1, 'lock': owner, 'path': str(point)})
        mount_id = dict(mount, mount_id='fsid:' + mount['fsid'])
        root = mount['root']
        if (mount['filesystem'] != 'fuse' or mount['readonly'] or root['uid'] != owner['uid']
                or record.get('mounted_directory') != {key: root[key] for key in ('device', 'inode')}
                or not registered_native_mount_matches(record['mount_identity'], mount_id, 'openbsd')):
            raise ValueError('OpenBSD R03 requires the original live CryFS mount')
    guard_owner(owner)
    return binding, runtime, fixture / 'journal'


def openbsd_worker_loss_process_probe(directory, probe_source):
    import ctypes
    import subprocess
    from pathlib import Path

    compiler = root_path(Path('/usr/bin/cc').resolve(strict=True))
    directory = root_path(directory, directory=True)
    source, output = directory / 'mount-probe.c', directory / 'mount-probe.so'
    with source.open('x', encoding='ascii') as stream:
        stream.write(probe_source)
    result = subprocess.run([str(compiler), '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
                             str(source), '-o', str(output)], cwd=directory, capture_output=True, timeout=20,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': str(directory)})
    if result.returncode or result.stdout or result.stderr:
        raise ValueError('OpenBSD R03 could not compile its trusted native process observer')
    library = ctypes.CDLL(str(root_path(output, single=True)))
    native = library.lurker_lab_process_probe
    native.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    native.restype = ctypes.c_int

    def read(pid):
        if type(pid) is not int or not 1 < pid < 2**31:
            raise ValueError('OpenBSD R03 process ID is outside the native range')
        result = ctypes.create_string_buffer(1024)
        if native(pid, result, len(result)):
            raise ValueError('OpenBSD R03 could not observe the original process')
        return load_json(result.value)

    return read


def openbsd_worker_loss_action(request, probe_source):
    from tempfile import TemporaryDirectory

    binding, runtime, journal = openbsd_worker_loss_binding(request)
    action = request['action']
    if action == 'bind':
        return {'schema': 1, 'binding': binding}
    with TemporaryDirectory(prefix='r03-probe-', dir=root_path(journal, directory=True)) as work:
        process = openbsd_worker_loss_process_probe(work, probe_source)
        worker, monitor = binding['worker'], binding['monitor']
        if action == 'interrupt':
            def still_owned():
                return (openbsd_worker_loss_binding(request)[0] == binding
                        and bsd_process_matches(monitor, process(monitor['pid']), 0)
                        and bsd_process_matches(worker, child := process(worker['pid']), 0)
                        and child['ppid'] == monitor['pid'])

            return {'schema': 1, 'signal': observe_bsd_sigkill(worker['pid'], still_owned)}

        if any(process(binding[role]['pid']) != {'absent': True} for role in ('worker', 'monitor')):
            raise ValueError('OpenBSD R03 archived session still has its worker or monitor')
        path = runtime / ('failed-' + binding['name']) / 'backend-result.json'
        try:
            record = private_session_record(path, 0)
        except FileNotFoundError:
            record = None
        terminal = None if record is None else {name: record[name] for name in ('code', 'signal', 'closed_ack')}
        return {'schema': 1, 'terminal': terminal}


def administrator_worker_loss_source():
    program = files('lurker_lab').joinpath('_assets/mount-probe.c').read_text(encoding='ascii')
    functions = (unique_object, reject_constant, load_json, root_path, boot_identity, guard_owner,
                 bounded_regular_file, private_session_directory, private_session_record, bound_worker_session,
                 mount_root_metadata, open_mount_directory, bsd_preferences_paths, openbsd_preferences_paths,
                 observe_openbsd_mount, registered_native_mount_matches, bsd_process_matches, observe_bsd_sigkill,
                 openbsd_worker_loss_binding, openbsd_worker_loss_process_probe, openbsd_worker_loss_action)
    prefix = ('import json,os,re,stat,sys\nfrom pathlib import Path\n'
              f'OPENBSD_PLAIN_FFS_BASE={OPENBSD_PLAIN_FFS_BASE!r}\nR03_KEY={R03_KEY!r}\nPROBE={program!r}\n')
    return prefix + '\n'.join(inspect.getsource(function) for function in functions) + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('OpenBSD R03 request exceeds its bound')
 print(json.dumps(openbsd_worker_loss_action(load_json(raw),PROBE),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''


class OpenBSDWorkerLoss(BSDWorkerLoss):
    def native_fault(self, action, binding=None):
        request = {'schema': 1, 'lock': self.owner, 'transaction': self.transaction, 'action': action, 'binding': binding}
        command = [self.sudo, '-n', '--', self.admin, '-I', '-S', '-B', '-c', administrator_worker_loss_source()]
        result = self.case.operation('r03-native-' + action, command, self.case.work, self.environment,
                                     timeout_seconds=45, control_input=json_bytes(request))
        response = load_json(bounded_regular_file(result['log'], 65536))
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained or response['schema'] != 1:
            raise ValueError(response.get('problem', 'OpenBSD R03 native observer did not complete'))
        return response

    def session_binding(self):
        return self.native_fault('bind')['binding']

    def interrupt_worker(self, binding, mount):
        if self.observe_mount() != mount:
            raise ValueError('OpenBSD R03 mount changed before the native fault')
        return self.native_fault('interrupt', binding)['signal']

    def archive_terminal_result(self, binding):
        return self.native_fault('archive', binding)['terminal']
