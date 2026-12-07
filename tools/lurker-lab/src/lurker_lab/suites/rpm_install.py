"""B05/B06 for a root-audited native RPM and its declared restoration."""

import hashlib
import os
from pathlib import Path

from lurker_lab.common.records import json_bytes, sha256_file
from .cases import CaseFailed
from .linux_guard import administrator_python
from .linux_payload import PUBLIC
from .package_lifecycle import check_command, cycle_package, decode_operation, restore_package, retain_uncertain
from .rpm_build import build_rpm
from .rpm_mutation import ROOT_MUTATE
from .rpm_prepare import ROOT_PREPARE
from .rpm_program import RPM, RPM_DB, RPM_MACROS, RPM_RC
from .workspace import source_clean


def frozen_tools(inputs):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('native RPM administrator program differs from the frozen suite archive')


def initial_installation(case, inputs):
    base = [RPM, '--rcfile', RPM_RC, '--macros', RPM_MACROS, '--dbpath', RPM_DB]
    query = case.operation('initial-package-query', [*base, '-q', '--qf', '%{NAME}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\n', 'lurker'],
                           inputs.source, inputs.environment, timeout_seconds=30)
    if case.retained:
        case.check('initial-installation-restorable', False)
    database = case.operation('initial-package-audit', [*base, '--verifydb'], inputs.source, inputs.environment, timeout_seconds=30)
    conflicts = [name for name in ['/usr/lib/lurker', *sorted('/' + value for value in PUBLIC)] if os.path.lexists(name)]
    observed = {'query_exit': query['exit'], 'query': Path(query['log']).read_text(), 'audit_exit': database['exit'],
                'audit': Path(database['log']).read_text(), 'conflicts': conflicts}
    case.add_evidence('initial-installation', observed)
    if case.retained:
        case.check('initial-installation-restorable', False)
    ready = observed['query_exit'] == 1 and observed['query'] == 'package lurker is not installed\n' and database['exit'] == 0 and not observed['audit'] and not conflicts
    if not ready:
        case.block('setup', {'capability': 'initial-installation-restore', 'observed': observed,
                             'required': 'absent candidate paths or a verified export of the initial installation'})
    case.check('initial-installation-restorable', True)


def native_action(case, inputs, identity, state, action, *, cleanup=False):
    frozen_tools(inputs)
    transaction = state['package_transaction']
    attempt = hashlib.sha256((case.prefix + '/' + action).encode()).hexdigest()[:32]
    request = {'schema': 1, 'action': action, 'attempt': attempt, 'transaction': transaction['id'], 'lock': transaction['lock']}
    operation = case.cleanup_operation if cleanup else case.operation
    result = operation('package-' + action, [identity.sudo, '-n', transaction['python'], '-I', '-S', '-B', '-c', ROOT_MUTATE],
                       inputs.source, inputs.environment, timeout_seconds=600 if cleanup else 7200, control_input=json_bytes(request))
    observed = decode_operation(case, ('cleanup-' if cleanup else '') + 'package-' + action, result)
    valid = (observed.get('transaction') == transaction['id'] and observed.get('action') == action and observed.get('attempt') == attempt
             and observed.get('sha256') == state['candidate']['sha256'] and observed.get('path') == '/usr/lib/lurker/bin/lurker'
             and type(observed.get('exit')) is int and 0 <= observed['exit'] <= 255 and type(observed.get('initial_restored')) is bool)
    retain_uncertain(case, observed, transaction['id'], action, valid=valid)
    code = observed['exit'] if valid and result['exit'] == 0 else result['exit'] or None
    return result, observed, code


def restore_rpm(case, inputs, identity, state):
    return restore_package(case, inputs, identity, state, native_action)


def cycle_rpm(case, inputs, identity, state):
    return cycle_package(case, inputs, identity, state, native_action)


def install_rpm(case, inputs, identity, state, assets, transaction_id, lock):
    if identity.system != 'Linux' or identity.host_id not in {'fedora', 'opensuse'}:
        raise ValueError('native RPM installation requires its Fedora or openSUSE host profile')
    source_clean(case, inputs)
    frozen_tools(inputs)
    try:
        python = administrator_python()
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-administrator-python', 'error': str(error)})
    initial_installation(case, inputs)
    candidate = build_rpm(case, inputs, identity, state, assets)
    packet = {name: candidate[name] for name in ('sha256', 'bytes', 'files', 'version', 'architecture', 'distribution', 'glibc_floor')}
    packet.update(package=str(candidate['path']), source_commit=inputs.product['commit'])
    request = {'schema': 1, 'action': 'prepare', 'transaction': transaction_id, 'lock': lock, 'candidate': packet}
    result = case.operation('package-prepare', [identity.sudo, '-n', python, '-I', '-S', '-B', '-c', ROOT_PREPARE],
                            inputs.source, inputs.environment, timeout_seconds=3600, control_input=json_bytes(request))
    prepared = decode_operation(case, 'package-prepare', result)
    valid = prepared.get('transaction') == transaction_id and type(prepared.get('ready')) is bool
    retain_uncertain(case, prepared, transaction_id, 'prepare', valid=valid)
    if result['exit'] != 0 or not valid or case.retained:
        check_command(case, 'candidate-install-exit', result, result['exit'] or None)
    if prepared['ready'] is not True:
        case.block('setup', {'capability': 'initial-installation-restore', 'observed': prepared})
    state['package_transaction'] = {'id': transaction_id, 'lock': lock, 'python': python, 'restored': False}
    case.cleanup = 'unknown'
    try:
        result, installed, code = native_action(case, inputs, identity, state, 'install')
        check_command(case, 'candidate-install-exit', result, code)
        case.check('installed-bytes-match', (installed.get('files') or {}).get('bytes_match') is True)
        case.check('installed-admin-owned', (installed.get('files') or {}).get('admin_owned') is True)
    except CaseFailed:
        restore_rpm(case, inputs, identity, state)
        raise
    state['installed'] = {'path': '/usr/lib/lurker/bin/lurker', 'sha256': candidate['sha256'], 'files': candidate['files'], 'layout': 'linux'}
    state['artifacts'].append({'name': 'B05-installed-candidate', 'kind': 'installed', 'sha256': candidate['sha256'], 'bytes': candidate['bytes']})
    case.cleanup = 'not-needed'
