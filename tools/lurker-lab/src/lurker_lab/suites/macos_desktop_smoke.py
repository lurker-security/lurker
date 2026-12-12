"""Admit the copied Mac app and report the native S05 window lifecycle."""

import os
from pathlib import Path
import platform

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from .desktop_recipe import macos_desktop_recipe
from .desktop_smoke import software_build
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from .macos_smoke import capture_state
from .macos_start_text import build_capture_probe
from .schema import digest, fields


def installed_desktop(case, state, *, cli=None):
    if cli is not None and (cli.case is not case or cli.state is not state or cli.binary != state['installed']['path']):
        raise ValueError('Mac desktop requires the original installed CLI package')
    cli_path = installed_candidate(case, state) if cli is None else cli.binary
    binary = Path(cli_path).with_name('lurker-desktop')
    record = state['installed']['files'].get('Contents/MacOS/lurker-desktop', {})
    try:
        expected = digest(record['sha256'])
        valid = (state['installed']['layout'] == 'macos' and record['mode'] == 0o755
                 and sha256_file(binary) == expected)
    except (OSError, KeyError, TypeError, ValueError):
        valid = False
    case.check('installed-desktop-admitted', valid)
    case.add_evidence('installed-desktop', {'path': str(binary), 'sha256': expected})
    return {'binary': str(binary), 'sha256': expected}


def read_observation(path, result, *, startup_text=False):
    try:
        if path.stat().st_size > 16384:
            return None
        value = read_json(path)
        fields(value, 'schema status reason observations cleanup retained')
        expected_exit = {'passed': 0, 'failed': 1, 'blocked': 2}[value['status']]
        if (type(value['schema']) is not int or value['schema'] != 1 or result['exit'] != expected_exit
                or not isinstance(value['observations'], dict) or not isinstance(value['retained'], list)
                or value['cleanup'] != ('retained' if value['retained'] else 'clean')
                or value['observations'].get('font_readability') not in (
                    {'unverified', 'readable', 'unreadable'} if startup_text else {'unverified'})):
            return None
        return value
    except (OSError, ValueError, KeyError, TypeError):
        return None


def owned_window(observed):
    window, process = observed.get('window'), observed.get('process')
    if not isinstance(window, dict) or not isinstance(process, dict):
        return False
    return (set(window) == {'pid', 'window', 'width', 'height'}
            and all(type(value) is int and value > 0 for value in window.values())
            and window['pid'] == process.get('pid') and bool(process.get('signature'))
            and process.get('signature_tz') == 'UTC')


def readable_text(observed):
    text = observed.get('startup_text')
    if not isinstance(text, dict) or text.get('status') != 'readable' or text.get('readable') is not True:
        return False
    frame, window = text.get('frame'), observed['window']
    return (observed['font_readability'] == 'readable' and isinstance(frame, dict)
            and frame.get('pid') == window['pid'] and frame.get('window') == window['window']
            and (frame.get('points_width'), frame.get('points_height')) == (window['width'], window['height'])
            and isinstance(text.get('frame_sha256'), str) and text['frame_sha256'] == frame.get('sha256')
            and text.get('shape_matches') == {'heading': True, 'description': True})


def desktop_smoke(case, inputs, identity, state):
    startup_text = case.recipe['parameters'].get('coverage') == 'window-and-startup-text'
    expected = macos_desktop_recipe('macos', startup_text=startup_text)
    if (identity.host_id != 'macos' or identity.system != 'Darwin' or platform.system() != 'Darwin'
            or identity.uid != os.getuid() or os.geteuid() != identity.uid or os.geteuid() == 0
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Mac desktop smoke requires its assigned native login-user recipe')
    request = installed_desktop(case, state) | {'uid': identity.uid}
    case.check('software-renderer-build', software_build(inputs.source))
    environment = private_environment(case, inputs)
    _, before = capture_state(case, inputs, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, failure_reason='timeout')
    if before['valid'] is not True:
        case.block('setup', {'capability': 'native-storage-inventory', 'error': before['error']})
    case.check('storage-inventory-readable', True)

    request_path, root = case.work / 'desktop-request.json', case.work / 'desktop-run-private'
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError('Mac desktop worker differs from the frozen suite archive')
    if startup_text:
        try:
            compiled = build_capture_probe(case.work / 'window-capture', lambda command: case.operation(
                'startup-capture-probe-compile', command, case.work, environment, timeout_seconds=90))
        except (OSError, ValueError) as error:
            case.add_evidence('startup-capture-error', {'problem': str(error)})
            case.check('startup-capture-probe-compiled', False, failure_reason='timeout' if case.retained else 'assertion')
        case.check('startup-capture-probe-compiled', True)
        request['capture'] = compiled
        case.add_evidence('startup-capture-probe', compiled)
    atomic_json(request_path, request)
    code = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
            'from lurker_lab.suites.macos_window_lifecycle import main;raise SystemExit(main())')
    argv = [inputs.tools['python'], '-I', '-B', '-c', code, str(inputs.tools_archive),
            '--request', str(request_path), '--root', str(root)]
    case.cleanup = 'unknown'
    value = None
    try:
        result = case.operation('desktop-run', argv, case.work, environment, timeout_seconds=90)
        case.check('display-run-completed', result['status'] == 'completed' and not case.retained,
                   argv=argv, exit_value=result['exit'], duration_ms=result['duration_ms'], log=result['published_log'])
        value = read_observation(root / 'result.json', result, startup_text=startup_text)
        case.add_evidence('desktop-observation', value if value is not None else {'valid': False})
        case.check('display-result-valid', value is not None)
        observed = value['observations']
        blocked = value['status'] == 'blocked' and value['cleanup'] == 'clean'
        reference_unavailable = value['reason'] in {'startup-reference-unavailable', 'startup-reference-geometry-unavailable'}
        block_reason = 'setup' if reference_unavailable else 'display'
        blocker = {'capability': 'macos-startup-text-reference' if reference_unavailable else 'macos-desktop-session',
                   'reason': value['reason']}
        if blocked and not observed.get('process'):
            case.block(block_reason, blocker)
        case.check('owned-window-visible', owned_window(observed))
        case.check('software-backend-selected', observed.get('software_backend_requested') is True)
        case.check('normal-close-sent', observed.get('normal_close_sent') is True)
        case.check('desktop-exit', observed.get('desktop_exit'))
        if startup_text:
            if blocked:
                case.block(block_reason, blocker)
            case.check('startup-text-readable', readable_text(observed))
        case.check('desktop-run-passed', value['status'] == 'passed' and value['cleanup'] == 'clean')
        try:
            installed = installed_package_unchanged(state)
        except (OSError, ValueError, KeyError, TypeError):
            installed = {'bytes_match': False, 'admin_owned': False}
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        if value is None or value['cleanup'] == 'retained' or case.retained:
            case.cleanup = 'retained'
            if value is not None:
                case.retained.extend({'kind': 'desktop-process', 'operation': str(root), 'reason': 'protocol', **item}
                                     for item in value['retained'] if isinstance(item, dict))
            if not case.retained:
                case.retained.append({'kind': 'desktop-cleanup-unverified', 'operation': str(root), 'reason': 'protocol'})
        elif case.status == 'BLOCKED' and not value['observations'].get('process'):
            case.cleanup = 'clean'
        else:
            _, after = capture_state(case, inputs, environment, 'storage-after', cleanup=True)
            same = after['valid'] is True and after == before and not case.retained
            case.cleanup = 'clean' if same else 'retained'
            if not same:
                case.retained.append({'kind': 'desktop-storage-inventory', 'operation': str(root), 'reason': 'protocol'})
            if case.status == 'PASS':
                case.check('storage-unchanged', same)
