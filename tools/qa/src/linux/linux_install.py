"""Shared B05/B06 receipts for root-audited native Linux packages."""

import hashlib
import os
from pathlib import Path

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.cases import CaseFailed
from .linux_guard import administrator_python
from lurker_lab.common.formats.linux_payload import PUBLIC
from lurker_lab.suites.packages.package_lifecycle import check_command, cycle_package, decode_operation, restore_package, retain_uncertain
from lurker_lab.suites.packages.rpm_mutation import ROOT_MUTATE as RPM_MUTATE
from lurker_lab.suites.packages.arch_mutation import ROOT_MUTATE as ARCH_MUTATE
from lurker_lab.suites.packages.rpm_prepare import ROOT_PREPARE as RPM_PREPARE
from lurker_lab.suites.packages.arch_prepare import ROOT_PREPARE as ARCH_PREPARE
from lurker_lab.suites.packages.gentoo_mutation import ROOT_MUTATE as GENTOO_MUTATE
from lurker_lab.suites.packages.gentoo_prepare import ROOT_PREPARE as GENTOO_PREPARE
from lurker_lab.suites.packages.arch_program import PACMAN
from lurker_lab.suites.packages.rpm_program import RPM, RPM_DB, RPM_MACROS, RPM_RC


HOSTS = {'rpm': {'fedora', 'opensuse'}, 'arch': {'archlinux'}, 'gentoo': {'gentoo'}}


def native_programs(kind):
    if kind == 'rpm':
        return RPM_PREPARE, RPM_MUTATE
    if kind == 'arch':
        return ARCH_PREPARE, ARCH_MUTATE
    if kind == 'gentoo':
        return GENTOO_PREPARE, GENTOO_MUTATE
    raise ValueError('unknown native Linux package format')


def frozen_tools(inputs):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('native Linux package administrator program differs from the frozen suite archive')


def rpm_audit():
    return [RPM, '--rcfile', RPM_RC, '--macros', RPM_MACROS, '--dbpath', RPM_DB, '--verifydb']


def initial_installation(case, inputs, kind):
    absent_code = 1
    if kind == 'rpm':
        audit_argv = rpm_audit()
        query_argv = [*audit_argv[:-1], '-q', '--qf', '%{NAME}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\n', 'lurker']
        absent, healthy = 'package lurker is not installed\n', ''
    elif kind == 'arch':
        base = [PACMAN, '--config', '/etc/pacman.conf', '--color', 'never']
        query_argv = [*base, '-Q', 'lurker']
        audit_argv, absent, healthy = [*base, '-Dk'], "error: package 'lurker' was not found\n", 'No database errors have been found!\n'
    elif kind == 'gentoo':
        query_argv = ['/usr/bin/portageq', 'match', '/', 'app-crypt/lurker']
        audit_argv = ['/usr/bin/portageq', 'has_version', '/', 'sys-apps/portage']
        absent, healthy, absent_code = '', '', 0
    else:
        raise ValueError('unknown native Linux package preflight')
    query = case.operation('initial-package-query', query_argv, inputs.source, inputs.environment, timeout_seconds=30)
    if case.retained:
        case.check('initial-installation-restorable', False)
    # rpm --verifydb reads the complete database, including on a cold boot.
    database = case.operation('initial-package-audit', audit_argv, inputs.source, inputs.environment,
                              timeout_seconds=300 if kind == 'rpm' else 30)
    conflicts = [name for name in ['/usr/lib/lurker', *sorted('/' + value for value in PUBLIC)] if os.path.lexists(name)]
    observed = {'query_exit': query['exit'], 'query': Path(query['log']).read_text(), 'audit_exit': database['exit'],
                'audit': Path(database['log']).read_text(), 'conflicts': conflicts}
    case.add_evidence('initial-installation', observed)
    if case.retained:
        case.check('initial-installation-restorable', False)
    ready = observed['query_exit'] == absent_code and observed['query'] == absent and database['exit'] == 0 and observed['audit'] == healthy and not conflicts
    if not ready:
        case.block('setup', {'capability': 'initial-installation-restore', 'observed': observed,
                             'required': 'absent candidate paths or a verified export of the initial installation'})
    case.check('initial-installation-restorable', True)


def native_action(case, inputs, identity, state, action, *, cleanup=False):
    frozen_tools(inputs)
    transaction = state['package_transaction']
    if identity.host_id not in HOSTS.get(transaction.get('kind'), set()):
        raise ValueError('native package action differs from its admitted host format')
    _, mutation = native_programs(transaction['kind'])
    attempt = hashlib.sha256((case.prefix + '/' + action).encode()).hexdigest()[:32]
    request = {'schema': 1, 'action': action, 'attempt': attempt, 'transaction': transaction['id'], 'lock': transaction['lock']}
    operation = case.cleanup_operation if cleanup else case.operation
    result = operation('package-' + action, [identity.sudo, '-n', transaction['python'], '-I', '-S', '-B', '-c', mutation],
                       inputs.source, inputs.environment, timeout_seconds=600 if cleanup else 7200, control_input=json_bytes(request))
    observed = decode_operation(case, ('cleanup-' if cleanup else '') + 'package-' + action, result)
    valid = (observed.get('transaction') == transaction['id'] and observed.get('action') == action and observed.get('attempt') == attempt
             and observed.get('sha256') == state['candidate']['sha256'] and observed.get('path') == '/usr/lib/lurker/bin/lurker'
             and type(observed.get('exit')) is int and 0 <= observed['exit'] <= 255 and type(observed.get('initial_restored')) is bool)
    retain_uncertain(case, observed, transaction['id'], action, valid=valid)
    code = observed['exit'] if valid and result['exit'] == 0 else result['exit'] or None
    return result, observed, code


def restore_linux(case, inputs, identity, state):
    return restore_package(case, inputs, identity, state, native_action)


def cycle_linux(case, inputs, identity, state):
    return cycle_package(case, inputs, identity, state, native_action)


def install_linux(case, inputs, identity, state, assets, transaction_id, lock, kind, *, saved=False):
    if identity.system != 'Linux' or identity.host_id not in HOSTS.get(kind, set()):
        raise ValueError('native Linux package installation differs from its admitted host format')
    preparation, _ = native_programs(kind)
    if not saved or case.plan["schema"] != 3:
        inputs.source_clean(case)
    frozen_tools(inputs)
    try:
        python = administrator_python()
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-administrator-python', 'error': str(error)})
    initial_installation(case, inputs, kind)
    if saved:
        candidate = state["candidate"]
    else:
        candidate = inputs.package(case, identity, state, kind, assets)
    packet = {name: candidate[name] for name in ('sha256', 'bytes', 'files', 'version', 'architecture', 'distribution', 'glibc_floor')}
    packet.update(package=str(candidate['path']), source_commit=inputs.product['commit'])
    request = {'schema': 1, 'action': 'prepare', 'transaction': transaction_id, 'lock': lock, 'candidate': packet}
    result = case.operation('package-prepare', [identity.sudo, '-n', python, '-I', '-S', '-B', '-c', preparation],
                            inputs.source, inputs.environment, timeout_seconds=3600, control_input=json_bytes(request))
    prepared = decode_operation(case, 'package-prepare', result)
    valid = prepared.get('transaction') == transaction_id and type(prepared.get('ready')) is bool
    retain_uncertain(case, prepared, transaction_id, 'prepare', valid=valid)
    if result['exit'] != 0 or not valid or case.retained:
        check_command(case, 'candidate-install-exit', result, result['exit'] or None)
    if prepared['ready'] is not True:
        case.block('setup', {'capability': 'initial-installation-restore', 'observed': prepared})
    state['package_transaction'] = {'id': transaction_id, 'lock': lock, 'python': python, 'restored': False, 'kind': kind}
    case.cleanup = 'unknown'
    try:
        result, installed, code = native_action(case, inputs, identity, state, 'install')
        check_command(case, 'candidate-install-exit', result, code)
        case.check('installed-bytes-match', (installed.get('files') or {}).get('bytes_match') is True)
        case.check('installed-admin-owned', (installed.get('files') or {}).get('admin_owned') is True)
    except CaseFailed:
        restore_linux(case, inputs, identity, state)
        raise
    state['installed'] = {'path': '/usr/lib/lurker/bin/lurker', 'sha256': candidate['sha256'], 'files': candidate['files'], 'layout': 'linux'}
    state['artifacts'].append({'name': 'B05-installed-candidate', 'kind': 'installed', 'sha256': candidate['sha256'], 'bytes': candidate['bytes']})
    case.cleanup = 'not-needed'
