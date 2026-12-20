"""Check missing optional tools and embedded age recovery in the Mac login session."""

import os
import secrets
import stat

from lurker_lab.common.records import atomic_bytes, bounded_regular_file
from lurker_lab.suites.file_crypto.age_passphrase import file_observation, terminal_check
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.file_crypto.file_discovery import discovery_candidates
from lurker_lab.suites.file_crypto.file_objects import object_snapshot
from lurker_lab.suites.file_crypto.file_output import staging_observation
from lurker_lab.suites.file_crypto.file_truncated import private_regular
from lurker_lab.suites.packages.installed import macos_candidate, private_environment
from .macos_file_isolation import discovery_scope, executable_record, sandbox_prefix
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, observe_tree


def prepare_isolation(case, inputs, environment, control, retained):
    missing = case.recipe['parameters']['missing_backend']
    try:
        scope = discovery_scope(missing, retained, control)
        prefix = sandbox_prefix(inputs.tools['python'], scope)
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'macos-process-sandbox', 'reason': str(error)})
    environment['PATH'] = scope['search_path']
    probe = case.operation('macos-sandbox-probe', prefix, case.work, environment, timeout_seconds=30)
    if case.retained or probe['status'] != 'completed':
        case.check('isolation-prepared', False, failure_reason='timeout')
    try:
        observed = load_json(bounded_regular_file(probe['log'], 65536))
    except (OSError, ValueError):
        observed = None
    if probe['exit'] != 0 or observed != scope:
        case.block('setup', {'capability': 'macos-process-sandbox', 'missing': missing,
                             'reason': 'Cannot verify all discovery paths and the retained executable',
                             'exit': probe['exit'], 'log': probe['published_log']})
    case.add_evidence('macos-isolation', observed)
    return prefix, scope


def macos_file_dependencies(case, inputs, state, fixture, binary):
    parameters = case.recipe['parameters']
    missing, retained = parameters['missing_backend'], parameters['retained_backend']
    tool = inputs.tools['gpg' if retained == 'gnupg' else retained]
    expected = parameters['input']
    payload = case.work / 'payload'
    source, failed, cipher, restored = (payload / name for name in ('input.pdf', 'missing.out', 'encrypted.age', 'restored.pdf'))
    cli, control = payload / 'lurker', payload / 'deny-control'
    case.cleanup = 'unknown'
    try:
        environment = private_environment(case, inputs)
        payload.mkdir(mode=0o700)
        atomic_bytes(control, b'E11 sandbox visibility check')
        prefix, scope = prepare_isolation(case, inputs, environment, control, tool)
        data = bounded_regular_file(fixture, expected['bytes'])
        atomic_bytes(source, data)
        original = object_snapshot(source)
        case.check('isolation-prepared', private_regular(original) and original['bytes'] == expected['bytes']
                   and original['sha256'] == expected['sha256'] and not os.path.lexists(failed))
        case.check('missing-backend-absent', scope['candidates'] == discovery_candidates(missing, environment['PATH'])
                   and set(scope['candidates']) <= set(scope['paths']) and str(control) in scope['existing'])
        case.check('retained-backend-present', scope['retained'] in discovery_candidates(retained, environment['PATH']))

        # A private byte copy keeps the original application bundle unchanged.
        installed = state['installed']
        admitted = installed['files']['Contents/MacOS/lurker']
        atomic_bytes(cli, bounded_regular_file(binary, 128 * 1024**2))
        cli.chmod(0o700)
        copied = executable_record(cli)
        case.add_evidence('copied-cli', copied)
        case.check('copied-cli-match', copied['uid'] == os.getuid() and copied['links'] == 1
                   and stat.S_IMODE(copied['mode']) == 0o700 and copied['sha256'] == admitted['sha256']
                   and copied['bytes'] == admitted['bytes'])

        credential = secrets.token_urlsafe(32).encode('ascii')
        prompts = ([], ['Passphrase: '], ['New passphrase: ', 'Confirm new passphrase: '])

        def runtime_unchanged():
            try:
                return executable_record(cli) == copied and discovery_scope(missing, tool, control) == scope
            except (OSError, ValueError):
                return False

        def run(label, argv, count):
            if not runtime_unchanged():
                case.add_evidence(label + '-runtime-check', {'unchanged': False})
                case.check(label + '-terminal-protocol', False)
            result = case.private_terminal_operation(label, [*prefix, *argv], case.work, environment, inputs,
                                                     prompts[count], [credential] * count,
                                                     timeout_seconds=30 if label == 'backend-version' else 60)
            terminal_check(case, label + '-terminal-protocol', result)
            case.check(label + '-exit', result['exit'])
            if label in ('backend-version', 'missing-backend'):
                diagnostic = 'backend-version' if label == 'backend-version' else 'dependency'
                case.check(label + '-diagnostic', result['diagnostics'].get(diagnostic) is True)

        run('backend-version', [str(tool), '--version' if retained == 'gnupg' else 'version'], 0)
        run('missing-backend', [str(cli), 'encrypt', '--method', missing, '--passphrase', str(source), str(failed)], 2)
        staging = staging_observation(case)
        case.add_evidence('missing-backend-staging', staging)
        case.check('missing-output-absent', not os.path.lexists(failed) and staging['valid'] and staging['count'] == 0
                   and set(payload.iterdir()) == {cli, control, source} and object_snapshot(source) == original)
        run('age-encrypt', [str(cli), 'encrypt', '--method', 'age', '--passphrase', str(source), str(cipher)], 2)
        encrypted = object_snapshot(cipher)
        case.add_evidence('age-cipher', encrypted)
        case.check('cipher-private', private_regular(encrypted))
        case.check('cipher-nonempty-and-distinct', 64 < encrypted['bytes'] <= 8 * 1024**2
                   and encrypted['sha256'] != expected['sha256'])
        run('age-decrypt', [str(cli), 'decrypt', '--method', 'age', '--passphrase', str(cipher), str(restored)], 1)
        case.check('runtime-unchanged', runtime_unchanged())
        case.check('input-unchanged', object_snapshot(source) == original and object_snapshot(cipher) == encrypted)
        plain = object_snapshot(restored)
        case.add_evidence('age-restored', plain)
        case.check('restored-private', private_regular(plain))
        case.check('restored-byte-match', plain['bytes'] == len(data) and plain['sha256'] == expected['sha256']
                   and bounded_regular_file(restored, len(data)) == data)
        staging = staging_observation(case)
        case.add_evidence('age-staging', staging)
        case.check('staging-absent', staging['valid'] and staging['count'] == 0
                   and set(payload.iterdir()) == {cli, control, source, cipher, restored})
        trees = {name: observe_tree(case.work / name) for name in ('payload', 'home', 'tmp')}
        case.add_evidence('private-services', trees)
        case.check('private-services-absent', all(item['exists'] and item['private'] and not item['sockets'] and not item['errors']
                                                  for item in trees.values()))
        after = macos_candidate(installed, state)
        case.add_evidence('installed-source-post', after)
        case.check('installed-source-unchanged', after['bytes_match'] and after['admin_owned']
                   and file_observation(fixture).get('sha256') == expected['sha256'])
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence('private-file-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'unknown'
        if not cleanup['clean'] and not case.retained:
            case.retained.append({'kind': 'private-fixture', 'path': str(case.work), 'reason': 'ownership'})
    case.check('cleanup-complete', cleanup['clean'])
