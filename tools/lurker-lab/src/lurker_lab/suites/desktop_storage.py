"""S06 shipping Linux GUI actions with native source and mounted payload checks."""

import os
import platform
import secrets
import shutil

from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from .cases import CaseBlocked, CaseFailed
from .desktop_exec import DesktopExecClient
from .desktop_mismatch_driver import helper_processes_closed, private_home_state
from .desktop_smoke import desktop_prerequisites, installed_desktop, prepare_linux_inventory, software_build
from .desktop_storage_cleanup import cleanup_desktop_storage
from .desktop_storage_recipe import desktop_storage_recipe
from .installed import private_environment
from .installed_helper import installed_package_unchanged
from .linux_desktop_storage_input import LinuxDesktopStorageInput
from .storage_case_inputs import prepare_storage_case_inputs
from .storage_fixture_case import LinuxStorageFixture, StorageFixtureFailure
from .storage_inventory import capture_storage
from .storage_payload_case import storage_payload_case
from .storage_smoke import storage_default_backend_matches, storage_leaf_matches, storage_open_chain_matches
from .x11_desktop import run_desktop
from .x11_probe import compile_x11_probe


def desktop_storage(case, inputs, identity, state, archive, owner):
    expected = desktop_storage_recipe(identity.host_id)
    if (identity.system != platform.system() or identity.system != 'Linux' or identity.uid != os.getuid()
            or os.geteuid() == 0 or case.recipe != expected or case.planned['key'] != expected['key']
            or state.get('package_transaction', {}).get('lock') != owner):
        raise ValueError('desktop storage requires its original frozen Linux recipe and package lock')
    desktop = installed_desktop(case, state)
    helper = state['installed']['files'].get('usr/lib/lurker/bin/lurker-helper')
    try:
        helper_valid = (isinstance(helper, dict) and helper.get('executable') is True
                        and sha256_file('/usr/lib/lurker/bin/lurker-helper') == helper.get('sha256'))
    except OSError:
        helper_valid = False
    case.check('installed-helper-admitted', helper_valid)
    case.check('software-renderer-build', software_build(inputs.source))
    payloads = prepare_storage_case_inputs(case, archive)
    tools = desktop_prerequisites(inputs.environment)
    selected = shutil.which('xdotool', path=inputs.environment['PATH'])
    tools['xdotool'] = {'path': selected, 'sha256': sha256_file(selected)} if selected else None
    case.add_evidence('desktop-prerequisites', {'tools': tools})
    if any(value is None for value in tools.values()):
        case.block('display', {'capability': 'desktop-display-tools', 'missing': sorted(name for name, value in tools.items() if value is None)})
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('desktop storage differs from the frozen suite archive')
    environment = private_environment(case, inputs)
    prepare_linux_inventory(case, inputs, environment)
    _, before = capture_storage(case, inputs, identity, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, failure_reason='timeout')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory', 'problem': 'native-storage-inventory-unavailable'})
    case.check('storage-inventory-readable', True)
    fixture = LinuxStorageFixture(case, inputs, identity, environment, owner)
    execution = flow = value = home_before = None
    workflow_done = ready = False
    display_started = False
    request_root = case.work / 'storage-display'
    secret = secrets.token_urlsafe(32).encode('ascii')

    def observe(action, identifier):
        try:
            return fixture.call(action)
        except StorageFixtureFailure as error:
            operation = error.result
            case.check(identifier, False, argv=operation.get('argv', []), exit_value=operation.get('exit'),
                       log=operation.get('published_log'), failure_reason='timeout' if operation.get('retained') else 'assertion')

    try:
        prepared = observe('prepare', 'source-parent-admitted')['claim']
        case.check('source-parent-admitted', storage_leaf_matches(prepared['source_parent'], prepared['source_parent_identity'], identity.uid, os.getgid())
                   and prepared['source'] is None)
        case.check('mountpoint-admitted', storage_leaf_matches(prepared['mountpoint'], prepared['mountpoint_identity'], identity.uid, os.getgid()))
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
            'timeout_seconds': 300}
        atomic_json(case.work / 'desktop-request.json', request)

        def workflow(input_owner):
            nonlocal execution, flow, home_before, workflow_done
            home_before = private_home_state(request_root / 'home')
            execution = DesktopExecClient(owner, input_owner.application, helper['sha256'], case.work / 'helper-execution', case.plan['deadline'])
            execution.start(); execution.control('before'); execution.begin()
            flow = LinuxDesktopStorageInput(input_owner, execution, prepared, secret)
            try:
                created = flow.create()
                case.add_evidence('create-ui', created)
                case.check('create-input-completed', created['input_completed'] is True)
                bound = observe('bind-source', 'created-source-owned')['claim']
                original, profile = bound['source'], bound['profile']
                case.check('created-source-owned', original['uid'] == identity.uid and original['gid'] == os.getgid()
                           and original['mode'] == 0o100600 and original['links'] == 1 and original['bytes'] == 536870912)
                case.check('created-backend-match', storage_default_backend_matches(profile))
                for phase in ('write', 'append', 'verify'):
                    opened_ui = flow.open(phase)
                    case.add_evidence('open-' + phase + '-ui', opened_ui)
                    case.check('open-' + phase + '-input-completed', opened_ui['input_completed'] is True)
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
                               and mounted['root']['mode'] == 0o40700)
                    case.check('open-' + phase + '-writable', mounted['readonly'] is False)
                    case.check('open-' + phase + '-volume-list-updated', opened_ui['after']['volume_state'] in {'one-rw-collapsed', 'one-rw-expanded'})
                    storage_payload_case(case, inputs, fixture, payloads, phase)
                    if phase == 'write':
                        storage_payload_case(case, inputs, fixture, payloads, 'namespace')
                    closed_ui = flow.close(phase)
                    case.add_evidence('close-' + phase + '-ui', closed_ui)
                    case.check('close-' + phase + '-input-completed', closed_ui['input_completed'] is True)
                    released = observe('observe-close-' + phase, 'close-' + phase + '-native-resources-released')
                    case.check('close-' + phase + '-native-resources-released', released['state']['status'] == 'closed'
                               and released['state']['release']['kernel_loops'] == 0 and released['state']['release']['process_references'] == 0)
                    case.check('close-' + phase + '-volume-list-refreshed', closed_ui['after']['volume_state'] == 'empty')
                final = observe('verify-closed', 'source-identity-stable')
                case.check('source-identity-stable', final['claim']['source'] == original and final['claim']['profile'] == profile
                           and final['state']['status'] == 'closed' and final['state']['next_phase'] == 3)
                workflow_done = True
                return True
            except Exception:
                # A completed open with a failed payload can close normally in
                # this same original window. Never replay a failed input action.
                if (fixture.state is not None and fixture.state['status'] == 'open' and not fixture.uncertain
                        and not case.retained and flow is not None and not flow.failed):
                    try:
                        phase = ('write', 'append', 'verify')[fixture.state['next_phase']]
                        closed = flow.close(phase)
                        case.add_evidence('failure-ui-close', closed)
                        fixture.call('observe-close-' + phase, cleanup=True)
                    except Exception as cleanup_error:
                        case.add_evidence('failure-ui-close-refused', {'error_type': type(cleanup_error).__name__})
                raise

        display_started = True
        value = run_desktop(request, workflow=workflow)
        case.add_evidence('desktop-input', value)
        if not workflow_done:
            case.check(case.recipe['assertions'][len(case.steps)]['id'], False)
        case.check('desktop-input-workflow-completed', value['status'] == 'passed')
        case.check('original-desktop-closed', value['observations'].get('normal_close_sent') is True
                   and value['observations'].get('desktop_exit') == 0 and value['cleanup'] == 'clean' and not value['retained'])
        try:
            execution.control('after')
            proof = execution.finish()
        except (OSError, ValueError):
            proof = None
        case.add_evidence('helper-execution', proof or {'valid': False})
        case.check('helper-executions-proven', proof is not None)
        case.check('helper-processes-closed', helper_processes_closed(execution))
        case.check('private-home-unchanged', home_before is not None and private_home_state(request_root / 'home') == home_before)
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
        if execution is not None:
            execution.wait()
        # run_desktop also writes this result when a CaseFailed unwinds its
        # callback, so a failure still has its original process cleanup proof.
        if value is None and (request_root / 'result.json').is_file():
            value = read_json(request_root / 'result.json')
            case.add_evidence('desktop-failed-input', value)
        closed = not display_started or (value is not None and value.get('cleanup') == 'clean' and not value.get('retained')
                  and value.get('observations', {}).get('desktop_exit') == 0
                  and value.get('observations', {}).get('normal_close_sent') is True
                  and (execution is None or helper_processes_closed(execution)))
        if home_before is not None:
            try:
                closed = closed and private_home_state(request_root / 'home') == home_before
            except (OSError, ValueError):
                closed = False
        if fixture.state is None:
            cleanup = {'clean': fixture.sequence == 0 and not fixture.uncertain and not case.retained, 'inventory_restored': False}
            case.cleanup = 'clean' if cleanup['clean'] else 'retained'
            if not cleanup['clean']:
                case.retained.append({'kind': 'desktop-storage-fixture', 'transaction': fixture.transaction, 'reason': 'protocol'})
        else:
            cleanup = cleanup_desktop_storage(case, inputs, identity, environment, fixture, before, closed)
    if ready:
        case.check('native-inventory-restored', cleanup['inventory_restored'])
        case.check('cleanup-complete', cleanup['clean'])
