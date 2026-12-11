"""Match the live DragonFly folder processes to the native session."""

from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .pkg_inputs import administrator_file


NATIVE_PROGRAM = '/usr/local/libexec/lurker/backends/lurker-dragonfly-native'


def dragonfly_process_matches(session, observed, uid):
    if not isinstance(session, dict) or not isinstance(observed, dict):
        return False
    birth = observed.get('birth_sec'), observed.get('birth_usec')
    return (type(uid) is int and uid >= 0 and type(session.get('pid')) is int and session['pid'] > 1
            and type(observed.get('pid')) is int and observed['pid'] == session['pid']
            and all(type(value) is int for value in birth) and birth[0] > 0 and 0 <= birth[1] < 1_000_000
            and session.get('birth') == f'{birth[0]}:{birth[1]}' and observed.get('zombie') is False
            and all(type(observed.get(name)) is int and observed[name] == uid for name in ('uid', 'ruid', 'svuid')))


def dragonfly_folder_roles_match(session, worker, monitor, uid):
    backend = session.get('backend')
    if backend not in {'gocryptfs', 'cryfs', 'cryptomator'} or type(uid) is not int or uid <= 0:
        return False
    engine_uid = 0 if backend == 'cryfs' else uid
    return (dragonfly_process_matches(session.get('process'), worker, engine_uid)
            and dragonfly_process_matches(session.get('supervisor'), monitor, 0)
            and worker['pid'] != monitor['pid']
            and type(worker.get('ppid')) is int and worker['ppid'] == monitor['pid'])


def observe_dragonfly_folder_roles(lifecycle, phase, mount, native_sha256):
    case = lifecycle.case
    [session] = lifecycle.read('lifetime')['sessions']
    if not lifecycle.native_session_matches(session, mount, 'dragonfly'):
        raise ValueError('DragonFly folder processes require the original writable session')
    tool, _ = administrator_file(NATIVE_PROGRAM, native_sha256)
    observed = {}
    for role, name in (('worker', 'process'), ('monitor', 'supervisor')):
        process = session.get(name)
        if not isinstance(process, dict) or type(process.get('pid')) is not int or process['pid'] <= 1:
            raise ValueError(f'DragonFly folder session lacks its {role} PID')
        argv = [lifecycle.sudo, '-n', '--', tool, 'process', str(process['pid'])]
        result = case.operation(phase + '-native-' + role, argv, case.work, lifecycle.environment, timeout_seconds=15)
        if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
            raise ValueError(f'DragonFly native {role} observation did not complete')
        observed[role] = load_json(bounded_regular_file(result['log'], 4096))
    case.add_evidence(phase + '-folder-roles', {'session': session, **observed})
    return (dragonfly_folder_roles_match(session, observed['worker'], observed['monitor'], lifecycle.identity.uid)
            and lifecycle.read('lifetime')['sessions'] == [session] and lifecycle.observe_mount() == mount)
