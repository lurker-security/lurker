"""Observe a fault only on the original DragonFly folder session."""

import inspect

from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from .bsd_preferences_observer import bsd_preferences_paths
from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .dragonfly_folder_roles import NATIVE_PROGRAM, dragonfly_folder_roles_match, dragonfly_process_matches
from .dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_HAMMER2_BASE
from .pkg_guard import boot_fields, boot_matches, guard_owner, root_path


def private_folder_record(directory, name, *, optional=False):
    import stat
    path = directory / name
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return None
        raise
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise ValueError('DragonFly folder record is not private')
    return load_json(bounded_regular_file(root_path(path, single=True), 65536))


def native_folder_query(tool, *arguments):
    import subprocess
    reply = subprocess.run([str(tool), *arguments], capture_output=True, check=True, timeout=10)
    if reply.stderr or not 0 < len(reply.stdout) <= 1024**2:
        raise ValueError('DragonFly cached native folder observation is unavailable')
    return load_json(reply.stdout)


def native_folder_ended(tool, process):
    result = native_folder_query(tool, 'process', str(process['pid']))
    return result == {'absent': True} or (result.get('zombie') is True and result.get('pid') == process['pid']
            and process['birth'] == f"{result.get('birth_sec')}:{result.get('birth_usec')}")


def native_folder_fault(request):
    from contextlib import closing
    import hashlib
    import os
    from pathlib import Path
    import platform
    import re
    import select
    import signal
    import stat

    required = {'schema', 'action', 'lock', 'transaction', 'backend', 'role', 'mount', 'native_sha256'}
    if (platform.system() != 'DragonFly' or not isinstance(request, dict) or set(request) != required
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in {'interrupt', 'archived'} or request['role'] not in {'worker', 'monitor'}
            or request['backend'] not in {'gocryptfs', 'cryfs', 'cryptomator'}):
        raise ValueError('DragonFly fault requires a fixed folder role and action')
    owner = guard_owner(request['lock'])
    vault, point = bsd_preferences_paths(DRAGONFLY_PLAIN_HAMMER2_BASE, request['transaction'])
    mount = request['mount']
    alias = Path(mount['source'])
    runtime = Path(f'/var/run/lurker-folders-{owner["uid"]}')
    name = alias.parent.name
    if (mount != {'fsid': mount['fsid'], 'source': str(alias), 'target': str(point), 'filesystem': 'fuse', 'readonly': False}
            or not isinstance(mount['fsid'], str) or re.fullmatch('[0-9a-f]{16}', mount['fsid']) is None
            or mount['fsid'] == '0' * 16 or alias != runtime / name / 'fuse'
            or re.fullmatch(r'session-[1-9][0-9]{0,9}-[0-9]{1,39}', name) is None):
        raise ValueError('DragonFly fault requires the exact session mount source')
    runtime = root_path(runtime, True)
    archived = request['action'] == 'archived'
    directory = root_path(runtime / ('failed-' + name if archived else name), True)
    directory_identity = directory.stat()
    if runtime.stat().st_mode & 0o077 or directory_identity.st_mode & 0o077:
        raise ValueError('DragonFly folder transaction is no longer private')
    tool = root_path(NATIVE_PROGRAM, single=True)
    with tool.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != request['native_sha256']:
            raise ValueError('DragonFly native observer differs from the installed package')
    session = private_folder_record(directory, 'session.json')
    worker, monitor = session['process'], session['supervisor']
    source_info = vault.lstat()
    if (session['source'] != str(vault) or session['mountpoint'] != str(point)
            or session['backend'] != request['backend'] or session['readonly'] is not False
            or not stat.S_ISDIR(source_info.st_mode) or source_info.st_uid != owner['uid']
            or session['source_identity'] != {'device': source_info.st_dev, 'inode': source_info.st_ino}
            or private_folder_record(directory, 'backend-process.json') != worker
            or any(type(record.get('pid')) is not int or record['pid'] <= 1 for record in (worker, monitor))
            or private_folder_record(directory, 'native-attach-result.json') != {'code': 0, 'mounted': mount}):
        raise ValueError('DragonFly fault cannot bind the original vault, mount and processes')

    def target_rows():
        return [row for row in native_folder_query(tool, 'mounts')
                if row['target'] == str(point) or row['source'] == str(alias) or row['fsid'] == mount['fsid']]

    evidence = {'schema': 1, 'role': request['role'], 'name': name, 'mount': mount,
                'worker': worker, 'monitor': monitor,
                'journal': {'device': directory_identity.st_dev, 'inode': directory_identity.st_ino}}
    if archived:
        result = private_folder_record(directory, 'backend-result.json', optional=True)
        terminal = None if result is None else {key: result[key] for key in ('code', 'signal', 'closed_ack')}
        close = private_folder_record(directory, 'native-close-result.json')
        released = (close == {'fsid': mount['fsid'], 'source': str(alias), 'target': str(point), 'success': True}
                    and not target_rows() and not (runtime / name).exists()
                    and native_folder_ended(tool, worker) and native_folder_ended(tool, monitor))
        guard_owner(owner)
        return evidence | {'released': released, 'terminal': terminal}

    if (session['mount_identity'] != mount['fsid'] or target_rows() != [mount]
            or private_folder_record(directory, 'backend-result.json', optional=True) is not None):
        raise ValueError('DragonFly fault requires the original active mount and live result writer')
    target = worker if request['role'] == 'worker' else monitor
    with closing(select.kqueue()) as exits:
        event = select.kevent(target['pid'], filter=select.KQ_FILTER_PROC,
                              flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
        exits.control([event], 0)
        guard_owner(owner)
        native_worker = native_folder_query(tool, 'process', str(worker['pid']))
        native_monitor = native_folder_query(tool, 'process', str(monitor['pid']))
        if (not dragonfly_folder_roles_match(session, native_worker, native_monitor, owner['uid'])
                or os.getsid(worker['pid']) != monitor['pid'] or os.getsid(monitor['pid']) != monitor['pid']
                or not os.path.samestat(directory_identity, directory.lstat())
                or exits.control(None, 1, 0)):
            raise ValueError('DragonFly fault could not revalidate the live worker and monitor')
        os.kill(target['pid'], signal.SIGKILL)
        [observed] = exits.control(None, 1, 8)
        if (observed.ident != target['pid'] or not observed.fflags & select.KQ_NOTE_EXIT
                or os.waitstatus_to_exitcode(observed.data) != -signal.SIGKILL
                or not native_folder_ended(tool, target)):
            raise ValueError('DragonFly fault did not observe SIGKILL for the original process')
    if request['role'] == 'monitor':
        remaining = native_folder_query(tool, 'process', str(worker['pid']))
        if dragonfly_process_matches(worker, remaining, 0 if session['backend'] == 'cryfs' else owner['uid']):
            evidence['worker_after_monitor'] = 'alive'
        elif native_folder_ended(tool, worker):
            evidence['worker_after_monitor'] = 'exited'
        else:
            raise ValueError('DragonFly monitor loss could not identify the original worker state')
    guard_owner(owner)
    return evidence | {'signal': int(signal.SIGKILL), 'exited': True}


def administrator_fault_source():
    functions = (unique_object, reject_constant, load_json, root_path, boot_fields, boot_matches, guard_owner,
                 bounded_regular_file, bsd_preferences_paths, private_folder_record, native_folder_query, native_folder_ended,
                 dragonfly_process_matches, dragonfly_folder_roles_match, native_folder_fault)
    source = ('import json,os,stat,sys\nfrom pathlib import Path\n'
              f'DRAGONFLY_PLAIN_HAMMER2_BASE={DRAGONFLY_PLAIN_HAMMER2_BASE!r}\nNATIVE_PROGRAM={NATIVE_PROGRAM!r}\n')
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly fault request exceeds its bound')
 print(json.dumps(native_folder_fault(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''


def observe_folder_fault(lifecycle, label, action, role, mount, *, cleanup=False):
    case = lifecycle.case
    native = {'fsid': mount['mount_id'].removeprefix('fsid:'), 'source': mount['source'],
              'target': mount['mountpoint'], 'filesystem': mount['filesystem'], 'readonly': mount['readonly']}
    request = {'schema': 1, 'action': action, 'lock': lifecycle.owner, 'transaction': lifecycle.transaction,
               'backend': lifecycle.backend, 'role': role, 'mount': native, 'native_sha256': lifecycle.native_sha256}
    argv = [lifecycle.sudo, '-n', '--', lifecycle.admin, '-I', '-S', '-B', '-c', administrator_fault_source()]
    operation = case.cleanup_operation if cleanup else case.operation
    result = operation(label, argv, case.work, lifecycle.environment, timeout_seconds=45, control_input=json_bytes(request))
    observed = load_json(bounded_regular_file(result['log'], 65536))
    case.add_evidence(label + '-record', observed)
    if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
        raise ValueError('DragonFly folder fault observation did not complete')
    return observed


def archived_folder_fault_matches(interrupted, recovered):
    import signal
    fields = ('schema', 'role', 'name', 'mount', 'worker', 'monitor', 'journal')
    terminal = recovered.get('terminal')
    if interrupted.get('role') == 'worker':
        expected = {'code': None, 'signal': int(signal.SIGKILL), 'closed_ack': False}
    else:
        expected = None
    return (interrupted.get('exited') is True and interrupted.get('signal') == signal.SIGKILL
            and all(name in interrupted and interrupted[name] == recovered.get(name) for name in fields)
            and recovered.get('released') is True and terminal == expected)
