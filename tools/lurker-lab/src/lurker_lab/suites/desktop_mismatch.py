"""S07 installed desktop refusal with native helper execution observation."""

import os
from pathlib import Path
import platform
import shutil

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from .desktop_mismatch_recipe import desktop_mismatch_recipe, macos_desktop_mismatch_recipe
from .desktop_smoke import desktop_prerequisites, installed_desktop, prepare_linux_inventory
from .installed import installed_under_lock, private_environment
from .installed_helper import installed_package_unchanged
from .schema import digest
from .storage_inventory import capture_storage
from .x11_probe import compile_x11_probe


RETIREMENT = {'schema': 1, 'events': 2, 'allowed': 2, 'mark_removed': True, 'queue_empty': True, 'file_unchanged': True}


def macos_desktop_mismatch_policy(case, identity):
    expected = macos_desktop_mismatch_recipe()
    if (identity.host_id != 'macos' or identity.system != 'Darwin' or platform.system() != 'Darwin'
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('The S07 policy result requires its original shared Mac recipe')
    case.block('setup', {'capability': 'intentional-negative-desktop-tests', 'policy': 'physical-mac-happy-only'})


def mismatch_result(path, system='Linux'):
    try:
        if path.stat().st_size > 2 * 1024**2:
            return None
        value = read_json(path)
        if (not isinstance(value, dict) or set(value) != {'schema', 'scope', 'status', 'reason', 'desktop', 'mismatch',
                'helper_execution', 'private_home_unchanged', 'target_directory_unchanged', 'helper_processes_closed', 'cleanup', 'retained'}
                or type(value['schema']) is not int or value['schema'] != 1 or value['scope'] != system.lower() + '-desktop-mismatch'
                or value['status'] not in {'passed', 'failed', 'blocked'} or value['cleanup'] not in {'clean', 'retained'}
                or not isinstance(value['retained'], list)
                or any(type(value[name]) is not bool for name in ('private_home_unchanged', 'target_directory_unchanged', 'helper_processes_closed'))
                or not isinstance(value['desktop'], dict)):
            return None
        return value
    except (OSError, ValueError, TypeError):
        return None


def desktop_mismatch(case, inputs, identity, state, owner):
    expected = desktop_mismatch_recipe(identity.host_id)
    bsd = identity.system in {'FreeBSD', 'NetBSD', 'DragonFly', 'OpenBSD'}
    if (identity.system != platform.system() or identity.system != expected['parameters']['system'] or identity.uid != os.getuid()
            or os.geteuid() == 0 or case.recipe != expected or case.planned['key'] != expected['key']
            or not installed_under_lock(state, owner)):
        raise ValueError('desktop mismatch requires its frozen native recipe and original package lock')
    desktop = installed_desktop(case, state)
    bsd_install = {'FreeBSD': ('pkg', 'usr/local/bin/lurker-helper'), 'NetBSD': ('netbsd', 'usr/pkg/bin/lurker-helper'),
                   'DragonFly': ('pkg', 'usr/local/bin/lurker-helper'),
                   'OpenBSD': ('openbsd', 'usr/local/bin/lurker-helper')}
    layout, helper_path = bsd_install.get(identity.system, ('linux', 'usr/lib/lurker/bin/lurker-helper'))
    helper = state['installed']['files'].get(helper_path)
    try:
        valid_helper = (state['installed'].get('layout', 'linux') == layout and helper.get('executable') is True
                        and digest(helper['sha256']) == helper['sha256'])
    except (AttributeError, ValueError, KeyError, TypeError):
        valid_helper = False
    case.check('installed-helper-admitted', valid_helper)
    tools = desktop_prerequisites(inputs.environment)
    selected = shutil.which('xdotool', path=inputs.environment['PATH'])
    tools['xdotool'] = {'path': selected, 'sha256': sha256_file(selected)} if selected else None
    case.add_evidence('desktop-prerequisites', {'tools': tools})
    if any(value is None for value in tools.values()):
        case.block('display', {'capability': 'desktop-display-tools', 'missing': sorted(name for name, value in tools.items() if value is None)})
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('desktop mismatch driver differs from the frozen suite archive')
    environment = private_environment(case, inputs)
    if not bsd:
        prepare_linux_inventory(case, inputs, environment)
    _, before = capture_storage(case, inputs, identity, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, failure_reason='timeout')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory', 'error': before.get('error', 'unavailable')})
    case.check('storage-inventory-readable', True)

    def compile_query(argv):
        value = case.operation('compile-display-observer', argv, case.work, environment, timeout_seconds=60)
        return {'exit': value['exit']}
    try:
        observer = compile_x11_probe(case.work / 'x11-observer', inputs.tools['cc'], compile_query)
    except (OSError, ValueError):
        case.check('display-observer-compiled', False)
    case.check('display-observer-compiled', True)
    root = case.work / 'mismatch'
    request = {'schema': 1, 'root': str(root), 'lock': owner, 'helper_sha256': helper['sha256'], 'deadline': case.plan['deadline'],
        'desktop': {'schema': 1, 'root': str(root / 'display'), 'binary': desktop['path'], 'binary_sha256': desktop['sha256'],
                    'uid': identity.uid, 'observer': {name: observer[name] for name in ('path', 'sha256')}, 'tools': tools,
                    'environment': {name: value for name, value in inputs.environment.items() if name in {'PATH', 'USER', 'LOGNAME'}},
                    'timeout_seconds': 120}}
    request_path = case.work / 'mismatch-request.json'
    atomic_json(request_path, request)
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.desktop_mismatch_driver import main;raise SystemExit(main())'
    value = None
    ready = display_missing = False
    case.cleanup = 'unknown'
    try:
        operation = case.operation('desktop-mismatch-run', [inputs.tools['python'], '-I', '-B', '-c', code,
                                   str(inputs.tools_archive), '--request', str(request_path)], case.work, environment, timeout_seconds=360)
        case.check('display-run-completed', operation['status'] == 'completed' and not case.retained,
                   exit_value=operation['exit'], argv=operation['argv'], duration_ms=operation['duration_ms'], log=operation['published_log'])
        value = mismatch_result(root / 'result.json', identity.system)
        case.add_evidence('desktop-mismatch', value if value is not None else {'valid': False})
        case.check('display-result-valid', value is not None)
        display = value['desktop']
        if (value['status'] == 'blocked' and display.get('status') == 'blocked'
                and value['cleanup'] == 'clean' and not value['retained'] and value['helper_execution'] is None
                and not display.get('inputs') and all(row.get('role') != 'desktop' for row in display['processes'])):
            display_missing = True
            return
        prefix = ['scroll'] if identity.system == 'FreeBSD' else []
        field = ['click', 'key', 'text']
        read = ['click', 'key', 'key']
        actions = prefix + field * 4 + read * 4 + (field + ['key', 'key']) * 2 + read + ['click'] + read * 2
        commands = display.get('inputs', [])
        case.check('private-input-completed', [item.get('action') for item in commands] == actions
                   and all(item.get('status') == 'passed' for item in commands))
        flow = value.get('mismatch')
        fields = [('password', 15), ('unequal-confirmation', 18), ('location', 21), ('filename', 24),
                  ('equal-confirmation-control', 29), ('unequal-restored', 34), ('password-retained', 37),
                  ('unequal-after-click', 41), ('password-after-click', 44)]
        phases = [{'phase': name, 'input_count': count + len(prefix)} for name, count in fields]
        window = display.get('observations', {}).get('window')
        checks = [{'input_count': 0, 'window': window, 'selection_verified': False}]
        checks += [{'input_count': phase['input_count'], 'window': window, 'selection_verified': True} for phase in phases]
        case.check('mismatch-fields-confirmed', isinstance(flow, dict) and flow.get('phases') == phases
                   and flow.get('target_directory_unchanged') is True and isinstance(window, dict)
                   and display.get('states') == checks)
        case.check('target-directory-preserved', value['target_directory_unchanged'] is True)
        case.check('private-home-unchanged', value['private_home_unchanged'] is True)
        observed = display.get('observations', {})
        case.check('original-desktop-closed', observed.get('normal_close_sent') is True and observed.get('desktop_exit') == 0
                   and display.get('cleanup') == 'clean' and not display.get('retained'))
        proof = value['helper_execution']
        retirement = proof.get('retirement') if isinstance(proof, dict) else None
        if bsd:
            fields = {'application_records', 'application_exit_traced', 'control_executions'}
            freebsd = identity.system == 'FreeBSD'
            if freebsd:
                fields.add('installed_helper_paths_verified')
            verified = (isinstance(retirement, dict) and set(retirement) == fields
                        and type(retirement['application_records']) is int and retirement['application_records'] > 0
                        and retirement['application_exit_traced'] is True and retirement['control_executions'] == 2
                        and (not freebsd or retirement['installed_helper_paths_verified'] is True))
        else:
            verified = retirement == RETIREMENT
        case.check('helper-execution-absence', isinstance(proof, dict) and proof.get('state') == 'completed'
                   and proof.get('unexpected_executions') == 0 and verified and proof.get('resources_closed') is True)
        case.check('helper-processes-closed', value['helper_processes_closed'] is True)
        case.check('desktop-mismatch-passed', value['status'] == 'passed' and operation['exit'] == 0)
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
        ready = True
    finally:
        closed = value is not None and value['cleanup'] == 'clean' and not value['retained']
        if value is not None and not closed:
            try:
                eventual = read_json(root / 'eventual.json')
                case.add_evidence('desktop-eventual-cleanup', eventual)
                closed = (eventual == {'schema': 1, 'helper_processes_closed': True, 'desktop_resources_closed': True, 'cleanup': 'clean'})
            except (OSError, ValueError, TypeError):
                pass
        if not closed or case.retained:
            case.cleanup = 'retained'
            case.retained.append({'kind': 'desktop-mismatch-resources', 'operation': str(root), 'reason': 'protocol'})
        else:
            _, after = capture_storage(case, inputs, identity, environment, 'storage-after', cleanup=True)
            same = after.get('valid') is True and after == before and not case.retained
            pristine = display_missing or (value['private_home_unchanged'] and value['target_directory_unchanged'])
            case.cleanup = 'clean' if same and pristine else 'retained'
            if case.cleanup != 'clean':
                case.retained.append({'kind': 'desktop-mismatch-state', 'operation': str(root), 'reason': 'protocol'})
            if ready and case.status == 'PASS':
                case.check('storage-unchanged', same and pristine)
        if display_missing:
            if case.cleanup == 'clean':
                case.block('display', {'capability': 'native-desktop-session', 'reason': value['reason']})
            case.check('private-input-completed', False)
