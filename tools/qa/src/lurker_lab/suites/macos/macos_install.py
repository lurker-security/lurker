"""B05/B06 for one protected Mac app while preserving global installations."""

import hashlib
from pathlib import Path
import stat

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.cases import CaseFailed
from .macos_mutation import ROOT_MUTATE
from .macos_prepare import ROOT_PREPARE
from .macos_program import administrator_python
from lurker_lab.suites.packages.package_lifecycle import check_command, cycle_package, decode_operation, restore_package, retain_uncertain
from lurker_lab.suites.workspace import source_clean


def frozen_tools(inputs):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('Mac administrator program differs from the frozen suite archive')


def native_action(case, inputs, identity, state, action, *, cleanup=False):
    frozen_tools(inputs)
    transaction = state['package_transaction']
    attempt = hashlib.sha256((case.prefix + '/' + action).encode()).hexdigest()[:32]
    request = {'schema': 1, 'transaction': transaction['id'], 'lock': transaction['lock'], 'action': action, 'attempt': attempt}
    argv = [identity.sudo, '-n', transaction['python'], '-I', '-S', '-B', '-c', ROOT_MUTATE]
    operation = case.cleanup_operation if cleanup else case.operation
    result = operation('package-' + action, argv, inputs.source, inputs.environment,
                       timeout_seconds=600 if cleanup else 7200, control_input=json_bytes(request))
    observed = decode_operation(case, ('cleanup-' if cleanup else '') + 'package-' + action, result)
    valid = (observed.get('transaction') == transaction['id'] and observed.get('action') == action
             and observed.get('attempt') == attempt and observed.get('sha256') == state['candidate']['sha256']
             and observed.get('prefix') == '/usr/local/share/lurker-lab/macos-apps/' + transaction['id']
             and observed.get('path') == '/usr/local/share/lurker-lab/macos-apps/' + transaction['id'] + '/Lurker.app/Contents/MacOS/lurker')
    retain_uncertain(case, observed, transaction['id'], action, valid=valid)
    code = observed.get('exit') if valid and type(observed.get('exit')) is int and result['exit'] == 0 else result['exit'] or None
    return result, observed, code


def restore_macos(case, inputs, identity, state):
    return restore_package(case, inputs, identity, state, native_action)


def cycle_macos(case, inputs, identity, state):
    return cycle_package(case, inputs, identity, state, native_action)


def install_macos(case, inputs, identity, state, transaction_id, lock, *, saved=False):
    if identity.system != 'Darwin' or identity.host_id != 'macos':
        raise ValueError('Mac installation requires the native Mac host profile')
    if not saved or case.plan["schema"] != 3:
        source_clean(case, inputs)
    frozen_tools(inputs)
    staged = state['staged']
    if (staged.get('kind') != 'macos-dmg' or staged['observation'].get('valid') is not True
            or staged['observation'].get('detached') is not True or staged['observation'].get('retained') is not False
            or staged['observation'].get('source_commit') != inputs.product['commit']
            or staged['observation'].get('sha256') != staged['sha256']
            or staged['version'] != (state['candidate']['version'] if saved and case.plan["schema"] == 3
                                     else case.recipe['parameters']['version'])):
        raise ValueError('Mac installation lacks its verified detached B04 distribution')
    try:
        python = administrator_python()
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-administrator-python', 'error': str(error)})
    package = Path(staged['archive'])
    info = package.lstat()
    candidate = {'artifact': str(package), 'sha256': staged['sha256'], 'bytes': info.st_size,
                 'app': str(staged['app']), 'files': staged['files'], 'version': staged['version'],
                 'architecture': 'arm64' if identity.arch == 'aarch64' else identity.arch, 'source_commit': inputs.product['commit']}
    request = {'schema': 1, 'action': 'prepare', 'transaction': transaction_id, 'lock': lock, 'candidate': candidate}
    result = case.operation('package-prepare', [identity.sudo, '-n', python, '-I', '-S', '-B', '-c', ROOT_PREPARE],
                            inputs.source, inputs.environment, timeout_seconds=3600, control_input=json_bytes(request))
    prepared = decode_operation(case, 'package-prepare', result)
    valid = prepared.get('transaction') == transaction_id and type(prepared.get('ready')) is bool
    retain_uncertain(case, prepared, transaction_id, 'prepare', valid=valid)
    if result['exit'] != 0 or not valid or case.retained:
        case.check('initial-installation-restorable', False)
    if prepared['ready'] is not True:
        case.block('setup', {'capability': 'initial-installation-restore', 'observed': prepared})
    case.check('initial-installation-restorable', prepared.get('initial', {}).get('prefix_absent') is True
               and prepared.get('initial_restored') is True)
    if not saved:
        case.command('native-package-exit', ['/usr/bin/hdiutil', 'verify', str(package)], inputs.source, inputs.environment)
    current = package.lstat()
    matching = (stat.S_ISREG(current.st_mode) and current.st_nlink == 1 and current.st_size == candidate['bytes']
                and sha256_file(package) == candidate['sha256'] and prepared.get('sha256') == candidate['sha256']
                and prepared.get('files', {}).get('bytes_match') is True and prepared.get('files', {}).get('admin_owned') is True
                and prepared.get('prefix') == '/usr/local/share/lurker-lab/macos-apps/' + transaction_id)
    if saved:
        if not matching:
            case.cleanup = 'unknown'
            case.block('setup', {'capability': 'verified-saved-dmg', 'problem': 'prepared app differs from the saved candidate'})
    else:
        case.check('native-package-valid', matching)
    state['candidate'] = candidate | {'path': package}
    state.setdefault('artifacts', []).append({'name': 'B05-native-dmg', 'kind': 'package', 'sha256': candidate['sha256'], 'bytes': candidate['bytes']})
    case.artifact_sha256 = candidate['sha256']
    state['package_transaction'] = {'id': transaction_id, 'lock': lock, 'python': python, 'restored': False}
    case.cleanup = 'unknown'
    try:
        result, installed, code = native_action(case, inputs, identity, state, 'install')
        check_command(case, 'candidate-install-exit', result, code)
        case.check('installed-bytes-match', (installed.get('files') or {}).get('bytes_match') is True)
        case.check('installed-admin-owned', (installed.get('files') or {}).get('admin_owned') is True)
    except CaseFailed:
        restore_macos(case, inputs, identity, state)
        raise
    state['installed'] = {'path': installed['path'], 'sha256': candidate['sha256'], 'files': candidate['files'],
                          'layout': 'macos', 'transaction': transaction_id}
    state['artifacts'].append({'name': 'B05-installed-candidate', 'kind': 'installed', 'sha256': candidate['sha256'], 'bytes': candidate['bytes']})
    case.cleanup = 'not-needed'
