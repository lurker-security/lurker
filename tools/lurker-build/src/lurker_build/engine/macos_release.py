"""Admit B04 only after the native Mac build and detached distribution audit."""

from pathlib import Path
import stat

from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.source import private_directory
from lurker_build.engine.artifact_file import publish_artifact
from lurker_build.common.validation import digest
from lurker_build.engine.source_check import source_clean
from .stage import BuildStopped, RELEASE_SECONDS


BUILD_JOBS = ('source-commit', 'source-tree', 'source-clean', 'veracrypt', 'folders', 'cryptomator',
              'filesystems', 'products', 'launcher', 'dmg')
AUDIT_JOBS = ('images-before', 'verify-image', 'attach', 'images-attached', 'volume-info', 'verify-mounted-signature',
              'signing-identity', 'images-before-detach', 'volume-before-detach', 'detach', 'images-after', 'verify-detached-copy')


def worker_argv(inputs, module, request, journal, output):
    if module not in {'macos_pipeline', 'macos_dmg'}:
        raise ValueError('unknown Mac qualification worker')
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_build.engine.' + module + ' import main;raise SystemExit(main())'
    return [inputs.tools['python'], '-I', '-B', '-c', code, str(inputs.tools_archive), '--request', str(request),
            '--sha256', sha256_file(request), '--journal', str(journal), '--output', str(output)]


def output_record(path):
    info = Path(path).lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024**2:
        raise ValueError('Mac worker result is linked, special or oversized')
    return read_json(path)


def capture_commands(case, journal, names, label):
    records = {}
    for name in names:
        root = Path(journal) / name
        if not (root / 'result.json').exists():
            continue
        record = output_record(root / 'result.json')
        logs = {}
        for filename, field in (('native.log', 'log_sha256'), ('stderr.log', 'stderr_sha256')):
            if field not in record:
                continue
            path = root / filename
            if path.is_symlink() or sha256_file(path) != digest(record[field]):
                raise ValueError('completed Mac child log changed after its terminal record')
            logs[filename] = case.add_log(label + '-' + name + '-' + ('stdout' if filename == 'native.log' else 'stderr'),
                                         path.read_bytes().decode('utf-8', errors='replace').encode('utf-8'))
        records[name] = record | {'logs': logs}
    case.add_evidence(label + '-commands', records)
    return records


def retain_uncertain(case, journal):
    case.cleanup = 'unknown'
    case.retained.append({'kind': 'macos-artifact-ownership', 'operation': str(journal), 'reason': 'protocol'})


def stopped_before_dmg(journal):
    """An aborted compiler has no image to detach. The formatter can own a separate session."""
    try:
        steps = {path.name for path in journal.iterdir()}
        if 'dmg' in steps or 'inputs.json' in steps:
            return False
        if 'filesystems' in steps:
            return output_record(journal / 'filesystems/result.json')['exit'] == 0
        return True
    except (OSError, ValueError, TypeError, KeyError):
        return False


def checked_worker(case, identifier, argv, inputs, observe, journal):
    try:
        result = case.operation(identifier, argv, inputs.source, inputs.environment, timeout_seconds=RELEASE_SECONDS)
    except BuildStopped as error:
        if (error.status == 'ABORTED' and identifier == 'native-build-exit'
                and not case.retained and stopped_before_dmg(journal)):
            raise
        if journal.exists():
            retain_uncertain(case, journal)
        raise
    observed = observe(result)
    case.check(identifier, observed, argv=argv, exit_value=result['exit'], duration_ms=result['duration_ms'],
               log=result['published_log'], failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')


def native_path(path):
    """Use the physical site parent that hdiutil reports, leaving the leaf for validation."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or path.is_symlink():
        raise ValueError('Mac build requires an absolute directory without a linked leaf')
    return path.parent.resolve(strict=True) / path.name


def build_macos(case, inputs, identity, cache_root, state, assets, build_runtimes):
    if identity.system != 'Darwin' or identity.host_id != 'macos' or identity.arch not in {'arm64', 'aarch64', 'x86_64'}:
        raise ValueError('Mac release adapter requires its native Mac host profile')
    source_clean(case, inputs)
    runtime = build_runtimes.get('macos-dmg')
    if runtime is None:
        case.block('setup', {'capability': 'build.macos-dmg-runtime', 'problem': 'required Mac packaging libraries are unavailable or incompatible'})
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('Mac build and distribution auditors differ from the frozen suite archive')
    architecture = 'arm64' if identity.arch == 'aarch64' else identity.arch
    version = case.recipe['parameters']['version']
    source, work = native_path(inputs.source), native_path(case.work)
    cache = native_path(private_directory(cache_root))
    target = str(native_path(inputs.environment['CARGO_TARGET_DIR']))
    pipeline = work / 'native-build-pipeline'
    request, output = work / 'macos-build-request.json', work / 'macos-build-result.json'
    atomic_json(request, {'source': str(source), 'product': {key: inputs.product[key] for key in ('commit', 'tree')},
                         'target': target, 'cache': str(cache), 'tools': inputs.tools,
                         'environment': inputs.environment | {'CARGO_TARGET_DIR': target}, 'jobs': inputs.jobs, 'architecture': architecture,
                         'assets': assets, 'runtime': runtime})
    built = {}

    def observed_build(result):
        failed_before_dmg = False
        try:
            built.update(output_record(output))
            commands = capture_commands(case, pipeline, BUILD_JOBS, 'macos-build')
            # native_command records a terminal exit before aborting the pipeline.
            # A failed compiler cannot leave a DMG if the packager never started.
            failed_before_dmg = (result['status'] == 'completed' and result['exit'] == 1
                                 and built.get('built') is False
                                 and not any(path.name in {'dmg', 'inputs.json'} for path in pipeline.iterdir())
                                 and any(row['exit'] > 0 and 'native.log' in row['logs']
                                         for row in commands.values()))
            valid = (result['exit'] == 0 and built.get('built') is True
                     and built.get('source_commit') == inputs.product['commit']
                     and built.get('candidate') == str(source / 'dist' / ('Lurker-' + version + '-macos-' + architecture + '.dmg'))
                     and built.get('inputs') == str(pipeline / 'inputs.json'))
            if valid:
                candidate = Path(built['candidate'])
                info = candidate.lstat()
                valid = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 8 * 1024**3
                         and info.st_size == built['bytes'] and sha256_file(candidate) == digest(built['sha256'])
                         and sha256_file(pipeline / 'inputs.json') == digest(built['inputs_sha256']))
        except (OSError, ValueError, KeyError, TypeError):
            valid = False
        case.add_evidence('macos-build-result', built)
        if not valid and not failed_before_dmg:
            # A failed product packager can retain its private image attachment.
            # Keep the machine lock until the original journal is reconciled.
            retain_uncertain(case, pipeline)
        return 0 if valid else result['exit'] if result['exit'] not in (0, None) else None

    argv = worker_argv(inputs, 'macos_pipeline', request, pipeline, output)
    argv.extend(['--progress', str(case.result_root.parent / 'progress.json')])
    checked_worker(case, 'native-build-exit', argv, inputs, observed_build, pipeline)
    case.artifact_sha256 = built['sha256']
    candidate = Path(built['candidate'])
    audit_root = work / 'distribution-audit'
    request, output = work / 'macos-audit-request.json', work / 'macos-audit-result.json'
    atomic_json(request, {'candidate': str(candidate), 'sha256': built['sha256'], 'bytes': built['bytes'],
                         'inputs': built['inputs'], 'inputs_sha256': built['inputs_sha256'], 'version': version,
                         'architecture': architecture, 'commit': inputs.product['commit'], 'assets': assets})
    audited = {}

    def observed_audit(result):
        try:
            audited.update(output_record(output))
            capture_commands(case, audit_root, AUDIT_JOBS, 'macos-audit')
            valid = (result['exit'] == 0 and audited.get('valid') is True and audited.get('retained') is False
                     and audited.get('detached') is True and audited.get('sha256') == built['sha256']
                     and audited.get('bytes') == built['bytes'] and audited.get('source_commit') == inputs.product['commit']
                     and audited.get('app') == str(audit_root / 'Lurker.app')
                     and audited.get('app_audit') == str(audit_root / 'app-audit.json'))
        except (OSError, ValueError, KeyError, TypeError):
            valid = False
        case.add_evidence('macos-distribution-result', audited)
        if audited.get('retained') is not False:
            retain_uncertain(case, audit_root)
        return valid

    checked_worker(case, 'staged-manifest-valid', worker_argv(inputs, 'macos_dmg', request, audit_root, output),
                   inputs, observed_audit, audit_root)
    case.check('staged-products', audited.get('products', []))
    case.check('backend-set', audited.get('backends', []))
    app_audit = read_json(audit_root / 'app-audit.json')
    build_inputs = read_json(pipeline / 'inputs.json')
    case.add_evidence('macos-app-audit', app_audit)
    case.add_evidence('macos-build-inputs', build_inputs)
    relative = 'evidence/' + case.prefix + '-staged.dmg'
    destination = case.result_root / relative
    published = publish_artifact(candidate, destination, built['sha256'])
    case.evidence.append(relative)
    state.setdefault('artifacts', []).append({'name': 'B04-native-dmg', 'kind': 'staged', **published})
    state['staged'] = {'archive': destination, 'sha256': built['sha256'], 'kind': 'macos-dmg', 'version': version,
                       'app': audit_root / 'Lurker.app', 'files': app_audit['files'], 'inputs': build_inputs, 'observation': audited}
