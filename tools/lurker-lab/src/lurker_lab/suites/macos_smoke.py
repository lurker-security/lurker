"""Run the installed Mac help command with read-only native storage checks."""

from pathlib import Path

from lurker_lab.common.records import read_json, sha256_file
from .installed import installed_candidate, private_environment
from .linux_smoke import help_commands
from .schema import fields


def capture_state(case, inputs, environment, label, *, cleanup=False):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('native Mac observer differs from the frozen suite archive')
    output = case.work / (label + '.json')
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.macos_state import main;raise SystemExit(main())'
    argv = [inputs.tools['python'], '-I', '-B', '-c', code, str(inputs.tools_archive),
            '--journal', str(case.work / (label + '-native')), '--output', str(output)]
    operation = case.cleanup_operation if cleanup else case.operation
    command = operation(label, argv, case.work, environment, timeout_seconds=30)
    try:
        observed = read_json(output)
        if command['exit'] != 0 or type(observed.get('schema')) is not int or observed['schema'] != 1 or observed.get('valid') is not True:
            observed = {'valid': False, 'error': observed.get('error', 'native Mac storage observation failed')}
        else:
            fields(observed, 'schema valid images disks')
            fields(observed['disks'], 'all whole disks')
            if (not isinstance(observed['images'], list) or not isinstance(observed['disks']['disks'], list)
                    or not observed['disks']['disks'] or not observed['disks']['all'] or not observed['disks']['whole']):
                raise ValueError('native Mac observer omitted its disk topology')
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        observed = {'valid': False, 'error': 'native Mac storage observation is missing or malformed'}
    case.add_evidence(label, observed)
    return command, observed


def cli_smoke(case, inputs, identity, state):
    if identity.system != 'Darwin' or case.recipe['parameters'].get('happy_only') is not True:
        raise ValueError('the Mac smoke adapter requires its native happy-only recipe')
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    command, before = capture_state(case, inputs, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, argv=command['argv'], exit_value=command['exit'],
                   duration_ms=command['duration_ms'], log=command['published_log'], failure_reason='timeout')
    if before['valid'] is not True:
        case.block('setup', {'capability': 'native-storage-inventory', 'error': before['error']})
    case.check('storage-inventory-readable', True)
    result = case.command('help-exit', [binary, '--help'], case.work, environment)
    case.check('help-subcommands', help_commands(Path(result['log']).read_text()))
    command, after = capture_state(case, inputs, environment, 'storage-after')
    case.check('storage-unchanged', after == before and not case.retained, argv=command['argv'], exit_value=command['exit'],
               duration_ms=command['duration_ms'], log=command['published_log'],
               failure_reason='timeout' if case.retained else 'assertion')
    case.cleanup = 'clean'
