"""Capture fixed native BSD storage observers and retain nested child ownership."""

from pathlib import Path

from lurker_lab.common.records import read_json, sha256_file


def capture_native_state(case, inputs, identity, environment, label, system, validate):
    modules = {'NetBSD': 'netbsd.netbsd_storage', 'OpenBSD': 'openbsd.openbsd_storage'}
    if system not in modules:
        raise ValueError('unknown native BSD storage observer')
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError(f'native {system} observer differs from the frozen suite archive')
    output = case.work/(label+'.json')
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.'+modules[system]+' import main;raise SystemExit(main())'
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
            observed = {'valid': False, 'error': observed.get('error', f'native {system} storage observation failed')}
        else:
            validate(observed)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        observed = {'valid': False, 'error': f'native {system} storage observation is missing or malformed'}
    case.add_evidence(label, observed)
    return command, observed
