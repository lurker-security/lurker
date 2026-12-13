"""Observe the native VeraCrypt builder prerequisites before a BSD release build."""

from pathlib import Path
import shutil

from lurker_lab.common.records import sha256_file


TOOLS = ('gmake', 'cc', 'c++', 'yasm', 'pkg-config', 'strip', 'ldd', 'readelf')


def bsd_build_prerequisites(case, inputs, identity):
    case.guard()
    if identity.system not in {'FreeBSD', 'OpenBSD'} or 'veracrypt' not in case.recipe['parameters']['backends']:
        return
    paths = {name: shutil.which(name, path=inputs.environment['PATH']) for name in TOOLS}
    missing = sorted(name for name, path in paths.items() if path is None)
    observed = {'schema': 1, 'system': identity.system, 'missing_tools': missing, 'tools': {}}
    for name, path in paths.items():
        if path is not None:
            observed['tools'][name] = {'path': path, 'resolved': str(Path(path).resolve(strict=True)),
                                       'sha256': sha256_file(path)}
    case.add_evidence('bsd-build-prerequisites', observed)
    if missing:
        case.block('setup', {'capability': 'bsd-veracrypt-build-tools', 'missing': missing})
    result = case.operation('bsd-build-libraries', [paths['pkg-config'], '--exists', 'fuse', 'libpcsclite'],
                            inputs.source, inputs.environment, timeout_seconds=30)
    if result['status'] != 'completed' or case.retained:
        case.check('native-build-exit', None, argv=result['argv'], exit_value=result['exit'],
                   duration_ms=result['duration_ms'], log=result['published_log'],
                   failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')
    if result['exit'] != 0:
        case.block('setup', {'capability': 'bsd-veracrypt-build-libraries', 'required': ['fuse', 'libpcsclite'],
                             'exit': result['exit'], 'log': result['published_log']})
