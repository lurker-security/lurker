"""Connect OpenBSD B05/B06 receipts to the guarded native package lifecycle."""

import hashlib
import os
from pathlib import Path

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.cases import CaseFailed
from lurker_lab.common.openbsd_guard import administrator_python, root_path
from .openbsd_mutation import ROOT_MUTATE
from .openbsd_prepare import ROOT_PREPARE
from lurker_lab.suites.packages.package_lifecycle import check_command, cycle_package, decode_operation, restore_package, retain_uncertain
from lurker_lab.suites.workspace import source_clean


def frozen_tools(inputs):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('OpenBSD administrator program differs from the frozen suite archive')


def initial_installation(case, inputs):
    memory = case.operation('native-memory-map-prerequisite', ['/sbin/sysctl', '-n', 'kern.allowkmem'],
                            inputs.source, inputs.environment, timeout_seconds=30)
    if case.retained:
        case.check('initial-installation-restorable', False)
    if memory['exit'] != 0 or Path(memory['log']).read_bytes() != b'1\n':
        case.block('setup', {'capability': 'native-process-memory-maps',
                             'required': 'The assigned host needs kern.allowkmem=1 at boot.'})
    try:
        database = root_path('/var/db/pkg', True)
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-package-database', 'error': str(error)})
    query = case.operation('initial-package-query', ['/usr/sbin/pkg_info', '-q', '-e', 'lurker-*'],
                           inputs.source, inputs.environment, timeout_seconds=30)
    roots = ('/usr/local/bin/lurker', '/usr/local/bin/lurker-helper', '/usr/local/bin/lurker-desktop',
             '/usr/local/libexec/lurker', '/usr/local/share/lurker')
    observed = {'exit': query['exit'], 'output': Path(query['log']).read_text(), 'database': str(database),
                'registrations': sorted(str(path) for pattern in ('lurker-*', 'partial-lurker-*') for path in database.glob(pattern)),
                'conflicts': [name for name in roots if os.path.lexists(name)]}
    case.add_evidence('initial-installation', observed)
    if case.retained:
        case.check('initial-installation-restorable', False)
    if observed['exit'] != 1 or observed['output'] or observed['registrations'] or observed['conflicts']:
        case.block('setup', {'capability': 'initial-installation-restore', 'observed': observed,
                             'required': 'absent candidate paths and registration or a verified initial installation export'})
    case.check('initial-installation-restorable', True)


def native_action(case, inputs, identity, state, action, *, cleanup=False):
    frozen_tools(inputs)
    transaction = state['package_transaction']
    if identity.system != 'OpenBSD' or identity.host_id != 'openbsd' or transaction.get('kind') != 'openbsd':
        raise ValueError('OpenBSD package action differs from its admitted native format')
    attempt = hashlib.sha256((case.prefix+'/'+action).encode()).hexdigest()[:32]
    request = {'schema': 1, 'action': action, 'attempt': attempt, 'transaction': transaction['id'], 'lock': transaction['lock']}
    operation = case.cleanup_operation if cleanup else case.operation
    result = operation('package-'+action, [identity.sudo, '-n', transaction['python'], '-I', '-S', '-B', '-c', ROOT_MUTATE],
                       inputs.source, inputs.environment, timeout_seconds=600 if cleanup else 7200, control_input=json_bytes(request))
    observed = decode_operation(case, ('cleanup-' if cleanup else '')+'package-'+action, result)
    valid = (observed.get('transaction') == transaction['id'] and observed.get('action') == action and observed.get('attempt') == attempt
             and observed.get('sha256') == state['candidate']['sha256'] and observed.get('path') == '/usr/local/bin/lurker'
             and type(observed.get('exit')) is int and 0 <= observed['exit'] <= 255 and type(observed.get('initial_restored')) is bool
             and observed.get('stage') in {'prepared', 'installed', 'removed', 'reinstalled', 'restored'})
    retain_uncertain(case, observed, transaction['id'], action, valid=valid)
    code = observed['exit'] if valid and result['exit'] == 0 else result['exit'] or None
    return result, observed, code


def restore_openbsd(case, inputs, identity, state):
    return restore_package(case, inputs, identity, state, native_action)


def cycle_openbsd(case, inputs, identity, state):
    return cycle_package(case, inputs, identity, state, native_action)


def install_openbsd(case, inputs, identity, state, transaction_id, lock, *, saved=False):
    if identity.system != 'OpenBSD' or identity.host_id != 'openbsd':
        raise ValueError('OpenBSD package installation requires its native host')
    frozen_tools(inputs)
    if not saved or case.plan["schema"] != 3:
        source_clean(case, inputs)
    try:
        python = administrator_python()
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-administrator-python', 'error': str(error)})
    initial_installation(case, inputs)
    if saved:
        candidate = state["candidate"]
    else:
        from lurker_lab.build.openbsd_build import build_openbsd
        candidate = build_openbsd(case, inputs, identity, state)
    packet = {name: candidate[name] for name in ('sha256', 'bytes', 'files', 'version', 'release', 'architecture',
                                                'dependencies', 'wantlibs', 'source_commit', 'native')}
    packet['package'] = str(candidate['path'])
    request = {'schema': 1, 'action': 'prepare', 'transaction': transaction_id, 'lock': lock, 'candidate': packet}
    result = case.operation('package-prepare', [identity.sudo, '-n', python, '-I', '-S', '-B', '-c', ROOT_PREPARE],
                            inputs.source, inputs.environment, timeout_seconds=600, control_input=json_bytes(request))
    prepared = decode_operation(case, 'package-prepare', result)
    valid = (prepared.get('transaction') == transaction_id and type(prepared.get('ready')) is bool
             and (prepared.get('ready') is False or prepared.get('sha256') == candidate['sha256']))
    retain_uncertain(case, prepared, transaction_id, 'prepare', valid=valid)
    if result['exit'] != 0 or not valid or case.retained:
        check_command(case, 'candidate-install-exit', result, result['exit'] or None)
    if prepared['ready'] is not True:
        case.block('setup', {'capability': 'initial-installation-restore', 'observed': prepared})
    state['package_transaction'] = {'id': transaction_id, 'lock': lock, 'python': python, 'restored': False, 'kind': 'openbsd'}
    case.cleanup = 'unknown'
    try:
        result, installed, code = native_action(case, inputs, identity, state, 'install')
        check_command(case, 'candidate-install-exit', result, code)
        case.check('installed-bytes-match', installed.get('files', {}).get('bytes_match') is True)
        case.check('installed-admin-owned', installed.get('files', {}).get('admin_owned') is True)
    except CaseFailed:
        restore_openbsd(case, inputs, identity, state)
        raise
    state['installed'] = {'path': '/usr/local/bin/lurker', 'sha256': candidate['sha256'], 'files': candidate['files'], 'layout': 'openbsd'}
    state['artifacts'].append({'name': 'B05-installed-candidate', 'kind': 'installed', 'sha256': candidate['sha256'], 'bytes': candidate['bytes']})
    case.cleanup = 'not-needed'
