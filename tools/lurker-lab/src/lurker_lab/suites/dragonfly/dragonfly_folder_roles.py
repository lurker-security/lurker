"""Match the live DragonFly folder processes to the native session."""

from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_process_exit import bsd_process_matches
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.recipes.pkg_inputs import administrator_file


NATIVE_PROGRAM = '/usr/local/libexec/lurker/backends/lurker-dragonfly-native'


def dragonfly_folder_roles_match(session, worker, monitor, uid):
    backend = session.get('backend')
    if backend not in {'gocryptfs', 'cryfs', 'cryptomator'} or type(uid) is not int or uid <= 0:
        return False
    engine_uid = 0 if backend == 'cryfs' else uid
    return (bsd_process_matches(session.get('process'), worker, engine_uid)
            and bsd_process_matches(session.get('supervisor'), monitor, 0)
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
