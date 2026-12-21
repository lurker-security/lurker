"""S09 checks Mac desktop forms in the assigned login session."""

import os
import platform
import subprocess

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.catalog import assertion, key_for
from .macos_desktop_forms import MacDesktopForms, SCREENSHOTS, STEPS
from .macos_desktop_smoke import installed_desktop, owned_window
from .macos_storage_controls import MacStorageControls, admit_input
from .macos_window_capture import CAPTURE, MacWindowCapture
from .macos_window_input import MacWindowInput
from .macos_window_lifecycle import run_desktop
from .macos_window_server import MacWindowServer


OPERATION = 'macos-desktop-controls'
# The initial view and Escape need no click. Command-A, six characters and
# Escape each use a fixed sequence of native key events.
DELIVERY = {'keyboard': 18, 'mouse_down': len(STEPS) - 2, 'mouse_up': len(STEPS) - 2}


def macos_controls_recipe(host):
    if host != 'macos':
        raise ValueError('Mac desktop controls require a Mac host')
    parts = key_for(host, 'S09').split('/')
    parts[7], parts[-1] = 'desktop', 'macos-controls'
    names = ('installed-artifact-match', 'installed-desktop-admitted', 'display-input-approved',
             'window-capture-approved', 'owned-window-visible', 'focused-window-confirmed',
             *STEPS, 'native-input-delivered', 'screenshots-complete', 'original-desktop-closed',
             'desktop-run-passed', 'installed-source-unchanged')
    return {'schema': 1, 'key': '/'.join(parts), 'id': 'S09', 'host': host, 'suite': 'smoke',
            'operation': OPERATION, 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'installed', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'release-owned-macos-desktop',
            'assertions': [assertion(name) for name in names],
            'parameters': {'system': 'Darwin', 'display': 'macos-console', 'backend': 'winit-software',
                           'profile': 'macos-1160x820', 'input_channel': 'pid-coregraphics',
                           'screenshots': list(SCREENSHOTS), 'close_protocol': 'AXPress',
                           'application_signals': 'forbidden'}}


def macos_controls(case, inputs, identity, state):
    expected = macos_controls_recipe('macos')
    if (identity.host_id != 'macos' or identity.system != 'Darwin' or platform.system() != 'Darwin'
            or not 0 < os.getuid() == os.geteuid() == identity.uid or case.status != 'PASS' or case.retained
            or case.recipe != expected or case.planned['key'] != expected['key']
            or inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256):
        raise ValueError('Mac controls require the assigned login user and frozen suite')
    case.guard()
    desktop = installed_desktop(case, state) | {'uid': identity.uid}
    environment = private_environment(case, inputs)
    server = MacWindowServer()
    admit_input(case, server, identity.uid)
    try:
        capture = MacWindowCapture(environment)
    except (AttributeError, OSError):
        case.block('display', {'capability': 'macos-window-capture'})
    if not os.access(CAPTURE, os.X_OK) or not capture.approved():
        case.block('display', {'capability': 'macos-window-capture', 'reason': 'screen-recording-unavailable'})
    case.check('window-capture-approved', True)
    root = case.work / 'desktop'
    root.mkdir(mode=0o700)
    completed, images, counts = [], {}, {}
    error = None

    def read_window(ui):
        case.guard()
        if case.elapsed() >= case.recipe['timeout_seconds'] * 1000:
            raise TimeoutError('Mac form deadline expired')
        return capture(ui)

    def workflow(child, window):
        nonlocal error, counts, completed, images
        try:
            owner = MacWindowInput(server, child, desktop['binary'], window)
            ui = MacStorageControls(owner, desktop['sha256'])
            forms = MacDesktopForms(ui, read_window, environment['HOME'])
            completed, images = forms.completed, forms.images
            with owner.delivery.watch(owner):
                forms.run()
            counts = owner.delivery.counts.copy()
            return True
        except (OSError, ValueError, subprocess.SubprocessError) as failure:
            error = type(failure).__name__
            return False

    result = None
    case.cleanup = 'unknown'
    try:
        result = run_desktop(desktop, root, server, workflow=workflow, environment=environment)
        observed = result['observations']
        case.add_evidence('desktop-observation', result)
        case.add_evidence('mac-input-delivery', {'counts': counts, 'error_type': error})
        clean = result['cleanup'] == 'clean' and not result['retained']
        if clean and result['status'] == 'blocked' and not observed.get('process'):
            case.block('display', {'capability': 'macos-desktop-session', 'reason': result['reason']})
        case.check('owned-window-visible', owned_window(observed))
        case.check('focused-window-confirmed', observed['focused_window'] and observed['software_backend_requested'])
        closed = clean and observed['normal_close_sent'] and observed['desktop_exit'] == 0
        if closed and error == 'PermissionError':
            case.block('display', {'capability': 'macos-window-input-or-capture'})
        for index, name in enumerate(STEPS):
            case.check(name, completed[index:index + 1] == [name],
                       failure_reason='timeout' if error in {'TimeoutError', 'TimeoutExpired'} else 'assertion')
            if name in SCREENSHOTS and name in images:
                case.add_screenshot(name, images[name])
        case.check('native-input-delivered', counts == DELIVERY)
        case.check('screenshots-complete', tuple(images) == SCREENSHOTS)
        case.check('original-desktop-closed', closed)
        case.check('desktop-run-passed', result['status'] == 'passed')
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        if result and result['cleanup'] == 'clean' and not result['retained']:
            case.cleanup = 'clean'
        else:
            case.cleanup = 'retained'
            for item in (result or {}).get('retained', []) or [{}]:
                case.retained.append({'kind': 'desktop-process', 'operation': str(root), 'reason': 'protocol', **item})
