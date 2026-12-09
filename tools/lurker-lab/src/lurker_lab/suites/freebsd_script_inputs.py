"""Prepare the pinned FreeBSD B03 source-test inputs as the build user."""

import hashlib
from pathlib import Path
import re

from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.environment.protected_install import observe_installation


CRYPTOMATOR_ARCHIVES = ('jfuse-api', 'jfuse-linux-amd64', 'fuse-nio-adapter')
DOWNLOAD_ARCHIVES = """
import json, pathlib, runpy, sys
builder, configuration, output, *names = sys.argv[1:]
download = runpy.run_path(builder)['verified_download']
archives = json.loads(pathlib.Path(configuration).read_text())['archives']
cache = pathlib.Path(output)
cache.mkdir(mode=0o700)
for name in names:
    download(archives[name], cache, False)
"""


def copy_verified_guardian_file(source, destination, expected):
    if source.is_symlink() or not source.is_file() or source.stat().st_size > 4 * 1024**2:
        raise ValueError('FreeBSD guardian test input is not a bounded regular file')
    content = source.read_bytes()
    if len(content) > 4 * 1024**2 or hashlib.sha256(content).hexdigest() != expected:
        raise ValueError('FreeBSD guardian test input differs from its audited native build')
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with destination.open('xb') as stream:
        stream.write(content)


def guardian_host_configuration(source, configuration):
    # Makefile.autoconf emits these defines whenever it evaluates the saved
    # host configuration. The protected audit preserves the configuration.
    assignments = re.findall(r'^\s*export (LKL_HOST_CONFIG_[A-Z0-9_]+)=([A-Za-z0-9_]+)\s*$', configuration, re.M)
    expected = ''.join(f'#define {name} {value}\n' for name, value in assignments).encode('ascii')
    with source.open('rb') as stream:
        observed = stream.read(65537)
    if (not expected or not observed or len(observed) > 65536
            or observed != expected * (len(observed) // len(expected))):
        raise ValueError('FreeBSD guardian generated host header differs from its audited configuration')
    return hashlib.sha256(observed).hexdigest()


def guardian_inputs(installation, destination):
    if installation is None:
        raise ValueError('the approved FreeBSD guardian is unavailable')
    directory = Path(installation['manifest']).parent
    manifest_path = directory / 'host-tool.json'
    manifest = read_json(manifest_path)
    receipt = read_json(directory / 'kernel-inputs.json')
    if (manifest['guardian_protocol'] != 'freebsd-lkl-guardian-5'
            or receipt['base_manifest_sha256'] != sha256_file(manifest_path)
            or receipt['base_binary_sha256'] != installation['sha256']):
        raise ValueError('FreeBSD guardian test inputs do not match the installed marker-5 build')
    executable = Path(manifest['build_command'][-1])
    if not executable.is_absolute() or executable.parts[-3:] != ('tools', 'lkl', 'lklfuse'):
        raise ValueError('FreeBSD guardian build does not identify the native source tree')
    source = executable.parents[2]
    static = {}
    for name, entry in receipt['source_files'].items():
        if name == 'tools/lkl/lklfuse.c' or name.startswith(('tools/lkl/include/', 'tools/lkl/lurker/')):
            static[name] = entry['sha256']
    generated = {f'tools/lkl/include/lkl/{name.removeprefix("headers/")}': checksum
                 for name, checksum in receipt['compiled_files'].items() if name.startswith('headers/')}
    if ('tools/lkl/lklfuse.c' not in static or 'tools/lkl/include/lkl.h' not in static
            or 'tools/lkl/include/lkl_host.h' not in static or not generated):
        raise ValueError('FreeBSD guardian native test input inventory is incomplete')
    host_header = 'tools/lkl/include/lkl_autoconf.h'
    generated[host_header] = guardian_host_configuration(source / host_header, receipt['host_configuration'])
    files = static | generated
    for name, checksum in files.items():
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('FreeBSD guardian test input path is outside the audited source tree')
        copy_verified_guardian_file(source / relative, destination / relative, checksum)
    return files


def input_stage(case, inputs, environment, label, argv):
    result = case.operation(label, argv, inputs.source, environment, timeout_seconds=600)
    if case.retained:
        case.check('unittest-exit', None, argv=argv, exit_value=result['exit'], log=result['published_log'],
                   duration_ms=result['duration_ms'], failure_reason='timeout')
    if result['status'] != 'completed' or result['exit'] != 0:
        case.block('setup', {'capability': label, 'exit': result['exit'], 'log': result['published_log']})


def freebsd_script_inputs(case, inputs, environment):
    guardian = case.work / 'guardian-source-test'
    try:
        installation = observe_installation('freebsd-guardian', 'lklfuse')
        files = guardian_inputs(installation, guardian)
    except (KeyError, OSError, TypeError, ValueError) as error:
        case.block('setup', {'capability': 'freebsd-guardian-source-tests', 'problem': str(error)})
    case.add_evidence('freebsd-guardian-source-inputs', {'installed': installation, 'files': files})
    port = inputs.source / 'native/folder/cryptomator/freebsd'
    lock = port / 'sources.json'
    cache, abi = case.work / 'cryptomator-source-test', case.work / 'cryptomator-native-abi'
    python = inputs.tools['python']
    input_stage(case, inputs, environment, 'freebsd-cryptomator-source-archives',
                [python, '-B', '-c', DOWNLOAD_ARCHIVES, str(inputs.source / 'scripts/build-freebsd-cryptomator.py'),
                 str(lock), str(cache), *CRYPTOMATOR_ARCHIVES])
    input_stage(case, inputs, environment, 'freebsd-cryptomator-native-abi',
                [python, '-B', str(port / 'probe.py'), '--cc', inputs.tools['cc'], '--output', str(abi)])
    profile = abi / 'abi-profile.json'
    try:
        report = read_json(abi / 'probe-result.json')
        if report['status'] != 'passed-native-header-probe' or report['abi_profile_sha256'] != sha256_file(profile):
            raise ValueError('FreeBSD ABI probe did not produce its verified native profile')
        archive_pins = read_json(lock)['archives']
        archives = {name: archive_pins[name] for name in CRYPTOMATOR_ARCHIVES}
        for pin in archives.values():
            if sha256_file(cache / pin['url'].rsplit('/', 1)[-1]) != pin['sha256']:
                raise ValueError('FreeBSD Cryptomator test archive differs from the pinned source')
    except (KeyError, OSError, TypeError, ValueError) as error:
        case.block('setup', {'capability': 'freebsd-cryptomator-source-inputs', 'problem': str(error)})
    case.add_evidence('freebsd-cryptomator-source-inputs', {'abi_profile_sha256': report['abi_profile_sha256'],
                                                          'archives': archives})
    return environment | {
        'LURKER_FREEBSD_LKL_BINARY': installation['path'],
        'LURKER_FREEBSD_LKL_CLIENT_SOURCE': str(guardian / 'tools/lkl/lklfuse.c'),
        'LURKER_FREEBSD_LKL_HEADERS': str(guardian / 'tools/lkl/include'),
        'LURKER_FREEBSD_CRYPTO_SOURCE_CACHE': str(cache),
        'LURKER_FREEBSD_ABI_PROFILE': str(profile),
    }
