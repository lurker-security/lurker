"""Build a native Linux package from verified staging and integration inputs."""

import stat

from lurker_build.common.recipes import checkout_scripts
from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.engine.artifact_file import publish_artifact
from lurker_build.engine.deb_build import glibc_floor, payload_expectations


FORMATS = {'rpm': {'distributions': {'fedora', 'opensuse-leap'}, 'suffix': '.rpm', 'auditor': 'rpm_package'},
           'arch': {'distributions': {'arch'}, 'suffix': '.pkg.tar.zst', 'auditor': 'arch_package'},
           'gentoo': {'distributions': {'gentoo'}, 'suffix': '.gentoo.tar.gz', 'auditor': 'gentoo_package'}}


def build_linux(case, inputs, identity, state, assets, kind):
    if kind not in FORMATS or identity.system != 'Linux' or identity.distribution not in FORMATS[kind]['distributions']:
        raise ValueError('native Linux package format differs from its native distribution')
    selected = FORMATS[kind]
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('native Linux package verifier differs from the frozen suite archive')
    staged = state['staged']
    files = payload_expectations(staged, assets)
    if sha256_file(staged['archive']) != staged['sha256']:
        raise ValueError('verified staging bytes changed before native Linux packaging')
    for name, expected in assets.items():
        if sha256_file(inputs.source / name) != expected:
            raise ValueError('Linux integration asset differs from the frozen product source')
    version = case.recipe['parameters']['version']
    package = case.work / ('candidate' + selected['suffix'])
    argv = [inputs.tools['python'], '-B', str(checkout_scripts(inputs.source) / 'packaging/build-linux-package.py'), '--archive', str(staged['archive']),
            '--sha256', staged['sha256'], '--source-commit', inputs.product['commit'], '--version', version, '--output', str(package)]
    environment = inputs.environment | {'PYTHONDONTWRITEBYTECODE': '1'}
    case.command('native-package-exit', argv, inputs.source, environment)
    try:
        info = package.lstat()
    except FileNotFoundError:
        info = None
    if info is None or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024**3:
        case.add_evidence('native-package-layout', {'valid': False})
        case.check('native-package-valid', False)
    package_sha = sha256_file(package)
    case.artifact_sha256 = package_sha
    state.setdefault('artifacts', []).append({'name': 'B05-native-' + kind, 'kind': 'package', 'sha256': package_sha, 'bytes': info.st_size})
    request, output, observed = case.work / 'package-request.json', case.work / 'package-audit.json', {}
    floor = glibc_floor(staged['observation']['manifest'])
    packet = {'package': str(package), 'sha256': package_sha, 'files': files, 'version': version,
              'architecture': identity.arch, 'glibc_floor': floor, 'journal': str(case.work / 'package-native-audit')}
    if kind == 'rpm':
        packet['distribution'] = identity.distribution
    elif kind == 'gentoo':
        packet['commit'] = inputs.product['commit']
        del packet['journal']
    atomic_json(request, packet)
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_build.common.formats.' + selected['auditor'] + ' import main;raise SystemExit(main())'
    verifier = [inputs.tools['python'], '-I', '-B', '-c', code, str(inputs.tools_archive), '--request', str(request), '--output', str(output)]

    def audit(result):
        try:
            if output.is_file():
                observed.update(read_json(output))
        except (OSError, ValueError, TypeError):
            observed.update(valid=False, error='native Linux package auditor output is malformed')
        case.add_evidence('native-package-audit', observed)
        if observed.get('timed_out') is True and isinstance(observed.get('retained'), dict):
            case.retained.append({'kind': 'process', **observed['retained'], 'reason': 'timeout'})
            case.cleanup = 'unknown'
        return result['exit'] == 0 and observed.get('valid') is True and observed.get('sha256') == package_sha

    case.command('native-package-valid', verifier, inputs.source, environment, observe=audit)
    relative = 'evidence/' + case.prefix + '-candidate' + selected['suffix']
    destination = case.result_root / relative
    artifact = publish_artifact(package, destination, package_sha)
    case.evidence.append(relative)
    candidate = {'path': destination, **artifact, 'files': files, 'version': version, 'architecture': identity.arch,
                 'distribution': identity.distribution, 'glibc_floor': floor, 'observation': observed}
    state['candidate'] = candidate
    return candidate
