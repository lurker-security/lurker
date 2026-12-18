"""Give source tests their required native tool names without changing the host."""

import os
from pathlib import Path
import platform

from lurker_lab.common.recipes.pkg_inputs import administrator_file


def input_stage(case, inputs, environment, label, argv):
    result = case.operation(label, argv, inputs.source, environment, timeout_seconds=600)
    if case.retained:
        case.check('unittest-exit', None, argv=argv, exit_value=result['exit'], log=result['published_log'],
                   duration_ms=result['duration_ms'], failure_reason='timeout')
    if result['status'] != 'completed' or result['exit'] != 0:
        case.block('setup', {'capability': label, 'exit': result['exit'], 'log': result['published_log']})


def script_test_environment(case, inputs):
    environment = inputs.environment | {'PYTHONDONTWRITEBYTECODE': '1'}
    # macOS can place the assigned tree under an alias such as /srv ->
    # /opt/srv. Give the test subprocess the canonical private directory so
    # layout and identity comparisons use the same spelling as realpath.
    if 'TMPDIR' in environment:
        environment['TMPDIR'] = str(Path(environment['TMPDIR']).resolve(strict=True))
    if case.recipe['host'] != 'freebsd':
        return environment
    if platform.system() != 'FreeBSD' or os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError('FreeBSD source tests require their native login user')
    problem = {'capability': 'test.gnu-patch', 'required': '/usr/local/bin/gpatch'}
    try:
        path, digest = administrator_file('/usr/local/bin/gpatch')
    except (OSError, ValueError):
        case.block('setup', problem | {'problem': 'protected GNU patch is unavailable'})
    result = case.operation('source-test-gnu-patch', [path, '--version'], inputs.source, environment, timeout_seconds=30)
    if result['status'] != 'completed' or result['exit'] != 0 or result.get('retained') or case.retained:
        case.block('setup', problem | {'problem': 'GNU patch version did not complete'})
    try:
        with Path(result['log']).open('rb') as stream:
            output = stream.read(65537)
        current = administrator_file('/usr/local/bin/gpatch')
        if len(output) > 65536 or not output.startswith(b'GNU patch ') or current != (path, digest):
            raise ValueError('source-test patch version or executable changed')
    except (OSError, ValueError):
        case.block('setup', problem | {'problem': 'GNU patch identity or version is invalid'})
    directory = case.work / 'source-test-tools'
    directory.mkdir(mode=0o700)
    (directory / 'patch').symlink_to(path)
    case.add_evidence('source-test-tools', {'schema': 1, 'patch': {'path': path, 'sha256': digest},
                                           'alias_directory': str(directory), 'host_configuration_changed': False})
    return environment | {'PATH': str(directory) + os.pathsep + environment['PATH']}
