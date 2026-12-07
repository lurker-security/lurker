"""Exercise the installed NetBSD CLI against complete native storage snapshots."""

from pathlib import Path

from lurker_lab.common.records import read_json, sha256_file
from .freebsd_smoke import exercise_cli
from .schema import fields


def capture_state(case, inputs, identity, environment, label):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('native NetBSD observer differs from the frozen suite archive')
    output = case.work/(label+'.json')
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.netbsd_storage import main;raise SystemExit(main())'
    argv = [inputs.tools['python'], '-I', '-B', '-c', code, str(inputs.tools_archive), '--sudo', identity.sudo,
            '--journal', str(case.work/(label+'-native')), '--output', str(output)]
    command = case.operation(label, argv, case.work, environment, timeout_seconds=120)
    try:
        observed = read_json(output)
        if observed.get('timed_out') is True:
            activity = observed.get('retained')
            if (isinstance(activity, dict) and type(activity.get('pid')) is int and activity['pid'] > 0
                    and isinstance(activity.get('argv'), list) and all(isinstance(value, str) for value in activity['argv'])
                    and activity.get('signature_tz') == 'UTC'):
                case.retained.append({'kind': 'process', **activity, 'reason': 'timeout'})
            else:
                case.retained.append({'kind': 'native-storage-state', 'operation': label, 'reason': 'protocol'})
            case.cleanup = 'unknown'
        if command['exit'] != 0 or type(observed.get('schema')) is not int or observed['schema'] != 1 or observed.get('valid') is not True:
            observed = {'valid': False, 'error': observed.get('error', 'native NetBSD storage observation failed')}
        else:
            fields(observed, 'schema valid mounts disks modules vnodes cgd')
            if any(not isinstance(observed[name], list) or not observed[name] for name in ('mounts', 'disks', 'modules', 'vnodes', 'cgd')):
                raise ValueError('native NetBSD observer omitted a storage inventory')
            for kind in ('vnodes', 'cgd'):
                for row in observed[kind]:
                    fields(row, 'device observation')
                    if not isinstance(row['device'], str) or not isinstance(row['observation'], str) or not row['observation'].startswith(row['device']+': '):
                        raise ValueError('native NetBSD device observation lost its identity')
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        observed = {'valid': False, 'error': 'native NetBSD storage observation is missing or malformed'}
    case.add_evidence(label, observed)
    return command, observed


def cli_smoke(case, inputs, identity, state):
    if identity.system != 'NetBSD':
        raise ValueError('this smoke adapter requires native NetBSD observations')
    return exercise_cli(case, inputs, state, lambda current, build, environment, label:
                        capture_state(current, build, identity, environment, label))
