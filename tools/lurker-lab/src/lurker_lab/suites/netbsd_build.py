"""Build a native NetBSD package and bind it to verified staging and OS inputs."""

import stat

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from .artifact_file import publish_artifact
from .netbsd_inputs import observe_inputs
from .pkg_build import payload_expectations


def build_netbsd(case, inputs, identity, state):
    if identity.system != 'NetBSD' or identity.host_id != 'netbsd':
        raise ValueError('NetBSD packaging requires its native host')
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('NetBSD package verifier differs from the frozen suite archive')
    staged = state['staged']
    files = payload_expectations(staged, inputs.product, identity)
    if sha256_file(staged['archive']) != staged['sha256']:
        raise ValueError('verified NetBSD staging changed before native packaging')
    version = case.recipe['parameters']['version']
    package = case.work/('lurker-' + version + '.tgz')
    argv = [inputs.tools['python'], '-B', str(inputs.source/'scripts/build-bsd-package.py'), '--archive', str(staged['archive']),
            '--sha256', staged['sha256'], '--commit', inputs.product['commit'], '--version', version, '--output', str(package)]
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
    state.setdefault('artifacts', []).append({'name': 'B05-native-netbsd', 'kind': 'package', 'sha256': package_sha, 'bytes': info.st_size})
    try:
        native = observe_inputs(case, inputs, identity, staged['observation']['manifest'])
    except (OSError, ValueError, KeyError, TypeError) as error:
        case.add_evidence('native-package-inputs-invalid', {'valid': False, 'error': str(error)})
        case.check('native-package-valid', False)
    request, output, observed = case.work/'package-request.json', case.work/'package-audit.json', {}
    atomic_json(request, {'package': str(package), 'sha256': package_sha, 'files': files, 'version': version,
                          **{name: native[name] for name in ('release', 'architecture', 'pkgtools_version', 'dependencies')}})
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.netbsd_package import main;raise SystemExit(main())'
    verifier = [inputs.tools['python'], '-I', '-B', '-c', code, str(inputs.tools_archive), '--request', str(request), '--output', str(output)]

    def audit(result):
        try:
            if output.is_file():
                observed.update(read_json(output))
        except (OSError, ValueError, TypeError):
            observed.update(valid=False, error='NetBSD package auditor output is malformed')
        case.add_evidence('native-package-audit', observed)
        return result['exit'] == 0 and observed.get('valid') is True and observed.get('sha256') == package_sha

    case.command('native-package-valid', verifier, inputs.source, environment, observe=audit)
    relative = 'evidence/' + case.prefix + '-candidate.tgz'
    destination = case.result_root/relative
    artifact = publish_artifact(package, destination, package_sha)
    case.evidence.append(relative)
    candidate = {'path': destination, **artifact, 'files': files, 'version': version, 'source_commit': inputs.product['commit'],
                 **{name: native[name] for name in ('release', 'architecture', 'pkgtools_version', 'dependencies')},
                 'native': native, 'observation': observed}
    state['candidate'] = candidate
    return candidate
