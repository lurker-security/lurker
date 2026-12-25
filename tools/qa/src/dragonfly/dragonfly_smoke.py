"""Exercise the installed DragonFly CLI with its native storage inventory."""

from pathlib import Path

from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.suites.freebsd.freebsd_smoke import exercise_cli
from lurker_lab.suites.schema import fields


def capture_state(case, inputs, identity, environment, label, *, references=None):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('native DragonFly observer differs from the frozen suite archive')
    output = case.work / (label + '.json')
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.dragonfly.dragonfly_state import main;raise SystemExit(main())'
    argv = [inputs.tools['python'], '-I', '-B', '-c', code, str(inputs.tools_archive), '--sudo', identity.sudo,
            '--journal', str(case.work / (label + '-native')), '--output', str(output)]
    if references:
        argv.extend(['--references', *map(str, references)])
    operation = case.cleanup_operation if references else case.operation
    command = operation(label, argv, case.work, environment, timeout_seconds=60)
    try:
        observed = read_json(output)
        if command['exit'] != 0 or type(observed.get('schema')) is not int or observed['schema'] != 1 or observed.get('valid') is not True:
            observed = {'valid': False, 'error': observed.get('error', 'native DragonFly storage observation failed')}
        elif references:
            fields(observed, 'schema valid processes observed_processes file_probes')
            if observed['observed_processes'] < 1 or observed['file_probes'] != 1:
                raise ValueError('Incomplete DragonFly process inventory')
        else:
            fields(observed, 'schema valid mounts disks modules vnodes mapper')
            if (any(not isinstance(observed[name], list) or not observed[name] for name in ('mounts', 'disks', 'modules'))
                    or not isinstance(observed['vnodes'], list) or type(observed['mapper']['available']) is not bool):
                raise ValueError('native DragonFly observer omitted its storage inventory')
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        observed = {'valid': False, 'error': 'native DragonFly storage observation is missing or malformed'}
    case.add_evidence(label, observed)
    return command, observed


def cli_smoke(case, inputs, identity, state):
    if identity.system != 'DragonFly':
        raise ValueError('this smoke adapter requires native DragonFly observations')
    return exercise_cli(case, inputs, state, lambda current, build, environment, label:
                        capture_state(current, build, identity, environment, label))
