"""Installed X11 desktop actions with native source and mounted payload checks."""

import os
import platform
import secrets
import shutil
import subprocess

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.suites.bsd.bsd_desktop_trace import BSDDesktopTrace, dragonfly_setid_trace_policy
from lurker_lab.suites.cases import CaseBlocked, CaseFailed
from .desktop_exec import DesktopAppendExecClient, DesktopExecClient
from .desktop_mismatch_driver import helper_processes_closed, private_home_state
from .desktop_smoke import desktop_prerequisites, installed_desktop, prepare_linux_inventory
from .desktop_storage_cleanup import cleanup_desktop_storage
from .desktop_storage_recipe import desktop_handoff_recipe, desktop_storage_recipe
from .desktop_volumes import desktop_volume_matches
from lurker_lab.suites.dragonfly.dragonfly_fixture_case import DragonFlyStorageFixture
from lurker_lab.suites.freebsd.freebsd_fixture_case import FreeBSDStorageFixture
from lurker_lab.suites.packages.installed import installed_under_lock, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.storage.mounted_identity import mounted_mode_matches
from lurker_lab.suites.netbsd.netbsd_fixture_case import NetBSDStorageFixture
from lurker_lab.suites.openbsd.openbsd_fixture_case import OpenBSDStorageFixture
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
from lurker_lab.suites.storage.storage_fixture_case import LinuxStorageFixture, StorageFixtureFailure
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_payload_case import storage_payload_case
from lurker_lab.suites.storage.storage_smoke import (storage_default_backend_matches, storage_leaf_matches, storage_open_chain_matches,
                            storage_original_command_terminal, storage_resources_released)
from .x11_desktop import run_desktop, storage_timeout
from .x11_desktop_storage_input import X11DesktopStorageInput
from .x11_probe import compile_x11_probe


def desktop_storage(case, inputs, identity, state, archive, owner):
    linux = identity.system == 'Linux'
    handoff = case.recipe['id'] == 'R06'
    expected = (desktop_handoff_recipe if handoff else desktop_storage_recipe)(identity.host_id)
    if (identity.system != platform.system() or identity.system != expected['parameters']['profile']['system']
            or identity.uid != os.getuid()
            or os.geteuid() == 0 or case.recipe != expected or case.planned['key'] != expected['key']
            or not installed_under_lock(state, owner)):
        raise ValueError('desktop storage requires its original frozen native recipe and package lock')
    if identity.system == 'DragonFly':
        policy = dragonfly_setid_trace_policy()
        if policy['observed'] not in {0, 1}:
            case.block('setup', policy)
        case.add_evidence('desktop-native-trace-policy', policy)
    environment = private_environment(case, inputs)
    cli = CliStorageFrontend(case, inputs, identity, state, environment, owner=owner) if handoff else None
    desktop = installed_desktop(case, state, cli=cli) if handoff else installed_desktop(case, state)
    helper_prefix = {'Linux': 'usr/lib/lurker/bin', 'NetBSD': 'usr/pkg/bin'}.get(identity.system, 'usr/local/bin')
    helper_path = helper_prefix + '/lurker-helper'
    helper = state['installed']['files'].get(helper_path)
    try:
        helper_valid = (isinstance(helper, dict) and helper.get('executable') is True
                        and sha256_file('/' + helper_path) == helper.get('sha256'))
    except OSError:
        helper_valid = False
    case.check('installed-helper-admitted', helper_valid)
    payloads = prepare_storage_case_inputs(case, archive)
    tools = desktop_prerequisites(inputs.environment)
    selected = shutil.which('xdotool', path=inputs.environment['PATH'])
    tools['xdotool'] = {'path': selected, 'sha256': sha256_file(selected)} if selected else None
    case.add_evidence('desktop-prerequisites', {'tools': tools})
    if any(value is None for value in tools.values()):
        case.block('display', {'capability': 'desktop-display-tools', 'missing': sorted(name for name, value in tools.items() if value is None)})
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('desktop storage differs from the frozen suite archive')
    if linux:
        prepare_linux_inventory(case, inputs, environment)
    _, before = capture_storage(case, inputs, identity, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, failure_reason='timeout')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory', 'problem': 'native-storage-inventory-unavailable'})
    def volume_list(label, *, opened=False):
        return desktop_volume_matches(case, environment, identity.system, ('/' + helper_path, helper['sha256']), label,
                                      claim=bound if opened else None, chain=fixture.state['current_chain'] if opened else None)

    try:
        empty = volume_list('initial')
    except (OSError, ValueError, KeyError, TypeError):
        case.check('storage-inventory-readable', False)
    if not empty:
        case.block('setup', {'capability': 'empty-desktop-volume-list'})
    case.check('storage-inventory-readable', True)
    fixture_type = {'Linux': LinuxStorageFixture, 'FreeBSD': FreeBSDStorageFixture, 'NetBSD': NetBSDStorageFixture,
                    'OpenBSD': OpenBSDStorageFixture, 'DragonFly': DragonFlyStorageFixture}[identity.system]
    fixture = fixture_type(case, inputs, identity, environment, owner)
    execution = flow = value = home_before = None
    workflow_done = ready = False
    display_started = display_missing = False
    trace_finished = False
    request_root = case.work / 'storage-display'
    secret = secrets.token_urlsafe(32).encode('ascii')
    bound = None
    phases = ('write', 'append', 'verify')

    def observe(action, identifier):
        try:
            return fixture.call(action)
        except StorageFixtureFailure as error:
            operation = error.result
            case.check(identifier, False, argv=operation.get('argv', []), exit_value=operation.get('exit'),
                       log=operation.get('published_log'), failure_reason='timeout' if operation.get('retained') else 'assertion')

    def bind_source():
        claim = observe('bind-source', 'created-source-owned')['claim']
        source = claim['source']
        case.check('created-source-owned', source['uid'] == identity.uid and source['gid'] == os.getgid()
                   and source['mode'] == 0o100600 and source['links'] == 1 and source['bytes'] == 536870912)
        if identity.system != 'OpenBSD':
            case.check('created-backend-match', storage_default_backend_matches(
                claim['profile'], identity.system, luks_format=claim.get('luks_format', 'luks2')))
        return claim

    def observe_mounted(phase):
        opened = observe('observe-open-' + phase, 'open-' + phase + '-source-chain-match')
        chain = opened['state']['current_chain']
        case.check('open-' + phase + '-source-chain-match', storage_open_chain_matches(chain, bound, identity))
        try:
            with fixture.mount_guard() as guard:
                mounted = guard.check()
        except (OSError, ValueError):
            mounted = None
        case.check('open-' + phase + '-mount-identity-match', mounted is not None and json_bytes(mounted) == json_bytes(chain['mount']))
        case.check('open-' + phase + '-caller-match', mounted['root']['uid'] == identity.uid and mounted['root']['gid'] == os.getgid()
                   and mounted_mode_matches(mounted, mounted['root']['mode'], 0o40700))
        case.check('open-' + phase + '-writable', mounted['readonly'] is False)

    def observe_closed(phase):
        released = observe('observe-close-' + phase, 'close-' + phase + '-native-resources-released')
        case.check('close-' + phase + '-native-resources-released', storage_resources_released(released['state'], identity.system))

    def check_final_source():
        final = observe('verify-closed', 'source-identity-stable')
        case.check('source-identity-stable', final['claim']['source'] == bound['source'] and final['claim']['profile'] == bound['profile']
                   and final['state']['status'] == 'closed' and final['state']['next_phase'] == 3)

    def cli_phase(phase):
        image, mountpoint = bound['image'], bound['mountpoint']
        cli.command('open-' + phase, image, mountpoint, secret, source=bound['source'] if linux else None)
        observe_mounted(phase)
        storage_payload_case(case, inputs, fixture, payloads, phase)
        if phase == 'write':
            storage_payload_case(case, inputs, fixture, payloads, 'namespace')
        closed = cli.command('close-' + phase, image, mountpoint)
        case.check('close-' + phase + '-original-processes-terminal', storage_original_command_terminal(closed) and not case.retained)
        observe_closed(phase)

    def finish_bsd_trace(normal_close):
        nonlocal trace_finished
        trace_finished = True
        try:
            return execution.finish(normal_close)
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    try:
        prepared = observe('prepare', 'source-parent-admitted')['claim']
        case.check('source-parent-admitted', storage_leaf_matches(prepared['source_parent'], prepared['source_parent_identity'], identity.uid, os.getgid())
                   and prepared['source'] is None)
        case.check('mountpoint-admitted', storage_leaf_matches(prepared['mountpoint'], prepared['mountpoint_identity'], identity.uid, os.getgid()))
        if handoff:
            cli.command('create', prepared['image'], prepared['mountpoint'], secret)
            bound = bind_source()
            cli_phase('write')
        def compile_query(argv):
            result = case.operation('compile-display-observer', argv, case.work, environment, timeout_seconds=60)
            return {'exit': result['exit']}
        try:
            observer = compile_x11_probe(case.work / 'x11-observer', inputs.tools['cc'], compile_query)
        except (OSError, ValueError):
            case.check('display-observer-compiled', False)
        case.check('display-observer-compiled', True)
        request = {'schema': 1, 'root': str(request_root), 'binary': desktop['path'], 'binary_sha256': desktop['sha256'],
            'uid': identity.uid, 'observer': {name: observer[name] for name in ('path', 'sha256')}, 'tools': tools,
            'environment': {name: value for name, value in inputs.environment.items() if name in {'PATH', 'USER', 'LOGNAME'}},
            'timeout_seconds': storage_timeout(identity.system)}
        atomic_json(case.work / 'desktop-request.json', request)

        def workflow(input_owner):
            nonlocal execution, flow, home_before, workflow_done, bound
            home_before = private_home_state(request_root / 'home')
            if not linux:
                execution = BSDDesktopTrace(owner, input_owner.application, desktop['sha256'], helper['sha256'],
                                            activity='handoff' if handoff else 'storage')
                execution.start()
            else:
                observer_type = DesktopAppendExecClient if handoff else DesktopExecClient
                execution = observer_type(owner, input_owner.application, helper['sha256'], case.work / 'helper-execution', case.plan['deadline'])
                execution.start()
                execution.control('before')
                execution.begin()
            flow = X11DesktopStorageInput(input_owner, execution, bound if handoff else prepared,
                                          secret, append_only=handoff, system=identity.system)
            may_close = False

            def checked_close(phase):
                nonlocal may_close
                may_close = False
                with fixture.mount_guard() as guard:
                    if guard.check() != fixture.state['current_chain']['mount'] or not volume_list(phase + '-before-lock', opened=True):
                        raise ValueError('desktop lock requires the original writable volume')
                return flow.close(phase)

            try:
                if not handoff:
                    created = flow.create()
                    case.add_evidence('create-ui', created)
                    case.check('create-input-completed', created['input_completed'] is True)
                    bound = bind_source()
                for phase in (('append',) if handoff else phases):
                    opened_ui = flow.open(phase)
                    case.add_evidence('open-' + phase + '-ui', opened_ui)
                    case.check('open-' + phase + '-input-completed', opened_ui['input_completed'] is True)
                    observe_mounted(phase)
                    case.check('open-' + phase + '-volume-list-updated', volume_list(phase + '-open', opened=True))
                    may_close = True
                    storage_payload_case(case, inputs, fixture, payloads, phase)
                    if phase == 'write':
                        storage_payload_case(case, inputs, fixture, payloads, 'namespace')
                    closed_ui = checked_close(phase)
                    case.add_evidence('close-' + phase + '-ui', closed_ui)
                    case.check('close-' + phase + '-input-completed', closed_ui['input_completed'] is True)
                    observe_closed(phase)
                    case.check('close-' + phase + '-volume-list-refreshed', volume_list(phase + '-closed'))
                if not handoff:
                    check_final_source()
                workflow_done = True
                return True
            except Exception:
                # A completed open with a failed payload can close normally in
                # this same original window. Never replay a failed input action.
                if (may_close and fixture.state is not None and fixture.state['status'] == 'open' and not fixture.uncertain
                        and not case.retained and flow is not None and not flow.failed):
                    try:
                        phase = phases[fixture.state['next_phase']]
                        closed = checked_close(phase)
                        case.add_evidence('failure-ui-close', closed)
                        fixture.call('observe-close-' + phase, cleanup=True)
                    except Exception as cleanup_error:
                        case.add_evidence('failure-ui-close-refused', {'error_type': type(cleanup_error).__name__})
                raise

        display_started = True
        value = run_desktop(request, workflow=workflow)
        case.add_evidence('desktop-input', value)
        if (value['status'] == 'blocked' and execution is None and value['cleanup'] == 'clean' and not value['retained']
                and all(row.get('role') != 'desktop' for row in value['processes'])):
            # Cleanup operations need the still-active case. Record the block
            # only after the empty or already closed handoff fixture retires.
            display_missing = True
            return
        if not workflow_done:
            case.check(case.recipe['assertions'][len(case.steps)]['id'], False)
        case.check('desktop-input-workflow-completed', value['status'] == 'passed')
        case.check('original-desktop-closed', value['observations'].get('normal_close_sent') is True
                   and value['observations'].get('desktop_exit') == 0 and value['cleanup'] == 'clean' and not value['retained'])
        if not linux:
            proof = finish_bsd_trace(True)
            helper_closed = execution.closed
        else:
            try:
                execution.control('after')
                proof = execution.finish()
            except (OSError, ValueError):
                proof = None
            helper_closed = helper_processes_closed(execution)
        case.add_evidence('helper-execution', proof or {'valid': False})
        case.check('helper-executions-proven', proof is not None and (linux or proof['state'] == 'completed'))
        case.check('helper-processes-closed', helper_closed)
        case.check('private-home-unchanged', home_before is not None and private_home_state(request_root / 'home') == home_before)
        if handoff:
            closed = observe('verify-closed', 'frontend-handoff-bound')
            case.check('frontend-handoff-bound', closed['claim'] == bound and closed['state']['next_phase'] == 2
                       and cli.binding == (bound['image'], bound['mountpoint'])
                       and (not linux or cli.source_binding == json_bytes(bound['source'])))
            cli_phase('verify')
            check_final_source()
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
        ready = True
    except (CaseFailed, CaseBlocked):
        raise
    except Exception as error:
        case.add_evidence('desktop-storage-refused', {'error_type': type(error).__name__})
        case.check(case.recipe['assertions'][len(case.steps)]['id'], False)
    finally:
        secret = None
        if flow is not None:
            flow.release_secret()
        if execution is not None and linux:
            execution.wait()
        # run_desktop also writes this result when a CaseFailed unwinds its
        # callback, so a failure still has its original process cleanup proof.
        if value is None and (request_root / 'result.json').is_file():
            value = read_json(request_root / 'result.json')
            case.add_evidence('desktop-failed-input', value)
        closed = not display_started
        if value is not None and value.get('cleanup') == 'clean' and not value.get('retained'):
            display_processes = value.get('processes')
            no_application = isinstance(display_processes, list) and all(row.get('role') != 'desktop' for row in display_processes)
            display_observed = value.get('observations', {})
            normal_close = display_observed.get('desktop_exit') == 0 and display_observed.get('normal_close_sent') is True
            closed = no_application or normal_close
        else:
            normal_close = False
        if execution is not None:
            if not linux and not trace_finished:
                trace = finish_bsd_trace(normal_close)
                case.add_evidence('failed-helper-execution', trace or {'valid': False})
            closed = closed and (helper_processes_closed(execution) if linux else execution.closed)
        if home_before is not None:
            try:
                closed = closed and private_home_state(request_root / 'home') == home_before
            except (OSError, ValueError):
                closed = False
        if (handoff and fixture.state is not None and fixture.state['status'] == 'open'
                and not fixture.uncertain and not case.retained):
            phase = phases[fixture.state['next_phase']]
            if phase in {'write', 'verify'} and cli.last_dispatched == 'open-' + phase:
                try:
                    result = cli.cleanup_close(phase)
                    if storage_original_command_terminal(result):
                        fixture.call('observe-close-' + phase, cleanup=True)
                except (OSError, ValueError, KeyError, TypeError) as cleanup_error:
                    case.add_evidence('failure-cli-close-refused', {'error_type': type(cleanup_error).__name__})
                if fixture.state['status'] == 'open':
                    closed = False
        if fixture.state is None:
            cleanup = {'clean': fixture.sequence == 0 and not fixture.uncertain and not case.retained, 'inventory_restored': False}
            case.cleanup = 'clean' if cleanup['clean'] else 'retained'
            if not cleanup['clean']:
                case.retained.append({'kind': 'desktop-storage-fixture', 'transaction': fixture.transaction, 'reason': 'protocol'})
        else:
            cleanup = cleanup_desktop_storage(case, inputs, identity, environment, fixture, before, closed)
        if display_missing:
            if cleanup['clean'] and cleanup['inventory_restored']:
                case.block('display', {'capability': 'native-desktop-session', 'reason': value['reason']})
            case.check(case.recipe['assertions'][len(case.steps)]['id'], False)
    if ready:
        case.check('native-inventory-restored', cleanup['inventory_restored'])
        case.check('cleanup-complete', cleanup['clean'])
