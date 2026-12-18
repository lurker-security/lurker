"""Give source tests their required native tool names without changing the host."""

import os
from pathlib import Path
import platform

from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.common.records import sha256_file


GNU_PATCH = {
    'freebsd': ('FreeBSD', '/usr/local/bin/gpatch'),
    'openbsd': ('OpenBSD', '/usr/local/bin/gpatch'),
    'netbsd': ('NetBSD', '/usr/pkg/bin/gpatch'),
    'dragonflybsd': ('DragonFly', '/usr/local/bin/gpatch'),
    'macos': ('Darwin', '/opt/homebrew/bin/gpatch'),
}


def patch_identity(system, path):
    if system != 'Darwin':
        return administrator_file(path)
    # Homebrew tools belong to the build user. This alias is for the
    # non-elevated source-test subprocess only, never package installation.
    binary = Path(path).resolve(strict=True)
    if (not binary.is_relative_to('/opt/homebrew') or not binary.is_file()
            or binary.stat().st_uid not in {0, os.getuid()} or binary.stat().st_mode & 0o022
            or not os.access(binary, os.X_OK)):
        raise ValueError('unexpected Homebrew patch tool')
    return str(binary), sha256_file(binary)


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
    if case.recipe['host'] not in GNU_PATCH:
        return environment
    system, required = GNU_PATCH[case.recipe['host']]
    if platform.system() != system or os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError(f'{system} source tests require their native login user')
    problem = {'capability': 'test.gnu-patch', 'required': required}
    try:
        path, digest = patch_identity(system, required)
    except (OSError, ValueError):
        case.block('setup', problem | {'problem': 'protected GNU patch is unavailable'})
    result = case.operation('source-test-gnu-patch', [path, '--version'], inputs.source, environment, timeout_seconds=30)
    if result['status'] != 'completed' or result['exit'] != 0 or result.get('retained') or case.retained:
        case.block('setup', problem | {'problem': 'GNU patch version did not complete'})
    try:
        with Path(result['log']).open('rb') as stream:
            output = stream.read(65537)
        current = patch_identity(system, required)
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
