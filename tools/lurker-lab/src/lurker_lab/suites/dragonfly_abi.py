"""Run the pinned DragonFly Go component through an ordinary native case."""

from pathlib import Path
import re
import shutil

from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.common.source import private_directory
from .catalog import assertion
from .schema import digest
from .workspace import source_clean


OPERATION = 'dragonfly-go-abi'
GO_VERSION = 'go version go1.26.11 dragonfly/amd64'
ENGINE_REVISION = '756cd453d7afe69fd2a00a7592fd2d9869a6f756'
FUSE_REVISION = '2d50fff207d78c197869fa492eff3a79bc1d8408'
ENGINE_ARCHIVE = 'gocryptfs-pinned-source.tar'
MODULE_ARCHIVE = 'cache/download/github.com/hanwen/go-fuse/v2/@v/v2.12.1-0.20261018182834-2d50fff207d7.zip'
WIRE_HEADER = Path('/usr/include/vfs/fuse/fuse_abi.h')
NATIVE_TESTS = (
    'TestNativeReadlinkAndTimes', 'TestNativeDirectoryCookies', 'TestNativeDirentBoundsAndWireSizes',
    'TestUnsupportedOperationsRemainErrors', 'TestNativeInitProtocol', 'TestNativePaddedWriteProtocol',
    'TestNativeWriteErrorProtocol', 'TestNativeTransportRefusesOrdinaryMountsAndUnrelatedDescriptors',
    'TestNativeStatfsPageUnits',
)
ABI = {'sizeof.struct fuse_init_out': 64, 'FUSE_KERNEL_VERSION': 7, 'FUSE_KERNEL_MINOR_VERSION': 28}
HELPER_CONTROLS = {'caller': True, 'unreaped_child': True, 'reaped_child': True, 'unprivileged_mutations_refused': True}
RUN_BUILD_COMPONENT = """\
import os
import runpy
import sys

script, cache, job, commit = sys.argv[1:]
os.environ.update(LURKER_NATIVE_CACHE_DIR=cache, LURKER_TEST_JOB_DIR=job, LURKER_TEST_SOURCE_COMMIT=commit)
sys.argv = [script]
runpy.run_path(script, run_name='__main__')
"""


def dragonfly_abi_recipe(lockfile_sha256):
    digest(lockfile_sha256)
    return {'schema': 1, 'key': 'dragonflybsd/Y03/gocryptfs/none/none/none/login-user/none/none/none/native-go-abi',
            'id': 'Y03', 'host': 'dragonflybsd', 'suite': 'platform', 'operation': OPERATION,
            'artifact_kind': 'source', 'timeout_seconds': 1800, 'requires': [], 'fixture': 'native-go-abi',
            'privilege': 'login-user', 'phase': 'source', 'cleanup': 'none',
            'parameters': {'lockfile_sha256': lockfile_sha256},
            'assertions': [assertion('source-clean'), assertion('native-go-version', GO_VERSION),
                           assertion('freeze-exit', 0), assertion('freeze-valid'), assertion('native-abi', ABI),
                           assertion('native-build-exit', 0),
                           assertion('native-tests', [{'name': name, 'outcome': 'pass', 'exit': 0} for name in NATIVE_TESTS]),
                           assertion('native-helper-controls', HELPER_CONTROLS)]}


def component_cache(case, cache_root):
    provided = Path(cache_root) / 'go-inputs'
    modules = provided / 'go-native-cache/mod'
    fallback = Path('base-source/sys/vfs/fuse/fuse_abi.h')
    header = WIRE_HEADER if WIRE_HEADER.is_file() else provided / fallback
    required = {
        provided / ENGINE_ARCHIVE: '6969e36aad99027ba87a1113eb9aff995af7457eb99b59f84ebd93ff42f84175',
        modules / MODULE_ARCHIVE: '36c636fdcff1b570b10cfd68cdd02e32be67614688e0a9560508fc582c55c049',
        header: '0f74fd0c9e3b84c454029777b75cf7b5aac207bef5d10dff2a5af16043fb9936',
    }
    observations = {}
    for path, expected in required.items():
        try:
            actual = sha256_file(path) if path.is_file() and path.stat().st_size <= 128 * 1024**2 else None
        except OSError:
            actual = None
        observations[str(path)] = {'expected': expected, 'sha256': actual}
    checksum = (modules / MODULE_ARCHIVE).with_suffix('.ziphash')
    available = checksum.is_file()
    if any(value['expected'] != value['sha256'] for value in observations.values()) or not available:
        case.block('setup', {'capability': 'dragonfly-go-abi-inputs', 'pinned': observations,
                             'module_checksum': {'path': str(checksum), 'available': available}})
    case.add_evidence('pinned-inputs', observations)
    minimum = {str(case.work): 1024**3, '/': 768 * 1024**2 + 1, '/tmp': 64 * 1024**2 + 1}
    capacity = {path: {'free_bytes': shutil.disk_usage(path).free, 'required_bytes': required_bytes}
                for path, required_bytes in minimum.items()}
    if any(row['free_bytes'] < row['required_bytes'] for row in capacity.values()):
        case.block('setup', {'capability': 'dragonfly-go-abi-capacity', 'paths': capacity})
    case.add_evidence('native-go-capacity', capacity)
    cache = private_directory(case.work / 'abi-cache')
    base = private_directory(cache / 'go-inputs')
    (base / ENGINE_ARCHIVE).symlink_to(provided / ENGINE_ARCHIVE)
    (base / 'go-native-cache').mkdir(mode=0o700)
    (base / 'go-native-cache/mod').symlink_to(modules, target_is_directory=True)
    (base / 'go-native-cache/build').mkdir(mode=0o700)
    if header != WIRE_HEADER:
        private_directory((base / fallback).parent)
        (base / fallback).symlink_to(header)
    return cache, base


def capture_record(case, label, path):
    try:
        record = read_json(path) if path.is_file() and not path.is_symlink() and path.stat().st_size <= 1024**2 else {}
    except (OSError, ValueError):
        record = {}
    if not isinstance(record, dict):
        record = {}
    case.add_evidence(label, record)
    return record


def native_test_log(case, result, work):
    commands = [item for item in result.get('commands', []) if item.get('argv', [])[1:2] == ['test']]
    if len(commands) != 1:
        return None
    command = commands[0]
    name = command.get('log', '')
    if not re.fullmatch(r'command-[0-9]{2}\.log', name):
        return None
    log = work / name
    if log.is_symlink() or not log.is_file() or log.stat().st_size > 1024**2 or sha256_file(log) != command.get('log_sha256'):
        return None
    return case.add_log('native-go-tests', log.read_bytes())


def run_dragonfly_abi(case, inputs, identity, roots):
    if identity.system != 'DragonFly' or identity.host_id != 'dragonflybsd':
        raise ValueError('native Go ABI case requires the assigned DragonFly host')
    source_clean(case, inputs)
    cache, base = component_cache(case, roots['cache_root'])
    env = inputs.environment
    version = case.operation('native-go-version', [inputs.tools['go'], 'version'], inputs.source, env, timeout_seconds=30)
    running_version = Path(version['log']).read_text().strip() if version['exit'] == 0 else None
    if not case.retained and running_version != GO_VERSION:
        case.block('setup', {'capability': 'dragonfly-pinned-native-go', 'version': running_version, 'expected': GO_VERSION})
    case.check('native-go-version', running_version, argv=version['argv'], exit_value=version['exit'],
               duration_ms=version['duration_ms'], log=version['published_log'])

    component = inputs.source / 'native/folder/gocryptfs/dragonfly'
    python = [inputs.tools['python'], '-I', '-B']
    manifests, work = base / 'manifests', cache / ('native-go-' + case.work.name)
    frozen = {}

    def collect_freeze(_):
        frozen.update(capture_record(case, 'native-freeze', manifests / 'inputs.json'))

    case.command('freeze-exit', [*python, str(component / 'freeze.py'), '--base', str(base),
                                 '--workspace', str(base / 'sources'), '--evidence', str(manifests)],
                 inputs.source, env, collect=collect_freeze)
    case.check('freeze-valid', frozen.get('status') == 'frozen-native-ABI-passed-no-transport'
               and frozen.get('engine_pin') == ENGINE_REVISION and frozen.get('go_fuse_pin') == FUSE_REVISION
               and frozen.get('go_version') == GO_VERSION and frozen.get('uid') == identity.uid)
    abi = capture_record(case, 'native-wire-abi', manifests / 'native-abi.json')
    case.check('native-abi', {name: abi.get(name) for name in ABI})
    native = {}
    logs = {}

    def collect_build(_):
        native.update(capture_record(case, 'native-build', work / 'result.json'))
        logs['test'] = native_test_log(case, native, work)
        if logs['test'] is not None:
            case.add_evidence('native-go-test-log', {'path': logs['test']})

    build = [*python, '-c', RUN_BUILD_COMPONENT, str(component / 'build.py'), str(cache), str(case.work),
             inputs.product['commit']]
    case.command('native-build-exit', build, inputs.source, env, collect=collect_build)
    log = logs['test']
    case.check('native-tests', native.get('native_tests') if log is not None else None, log=log)
    observed = (native.get('native_helper_controls') if native.get('status') == 'compiled-native-controls-passed-no-live-mount'
                and native.get('source') == inputs.product['commit'] and native.get('uid') == identity.uid else None)
    case.check('native-helper-controls', observed)
