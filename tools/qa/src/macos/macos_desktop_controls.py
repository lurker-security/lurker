"""Check Mac desktop forms and file actions in the assigned login session."""

import os
import platform
import subprocess
import time

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.catalog import assertion, key_for
from ..desktop.desktop_files import WORKFLOWS, exercise_files
from ..interfaces.private_cleanup import cleanup_private_trees
from .macos_desktop_forms import MacDesktopForms, SCREENSHOTS, STEPS, appearance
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


def confirm_file_input(ui, home, confirmed):
    # A tagged event confirms delivery to the process only. Require a change
    # in the app's private preference file before entering any file data.
    for choice in ('light', 'dark'):
        if appearance(home, choice):
            raise ValueError('The original appearance changed before input')
        ui.click(190, 36)
        deadline = time.monotonic() + 5
        while not appearance(home, choice):
            if time.monotonic() >= deadline:
                raise TimeoutError('The desktop did not save the requested appearance')
            time.sleep(0.1)
        confirmed.append(choice)


def macos_controls_recipe(host, *, workflow=None):
    if host != 'macos':
        raise ValueError('Mac desktop controls require a Mac host')
    identifier = 'S10' if workflow else 'S09'
    parts = key_for(host, identifier).split('/')
    parts[7], parts[-1] = 'desktop', workflow or 'macos-controls'
    if workflow:
        parts[5] = 'file'
        if workflow == 'file-round-trip':
            parts[2], parts[8] = 'age', 'passphrase'
    steps = ('light-setting-saved', 'dark-setting-saved', *WORKFLOWS[workflow]) if workflow else STEPS
    names = ['installed-artifact-match', 'installed-desktop-admitted', 'display-input-approved']
    if not workflow:
        names.append('window-capture-approved')
    names.extend(('owned-window-visible', 'focused-window-confirmed', *steps, 'native-input-delivered',
                  'private-files-removed' if workflow else 'screenshots-complete',
                  'original-desktop-closed', 'desktop-run-passed', 'installed-source-unchanged'))
    return {'schema': 1, 'key': '/'.join(parts), 'id': identifier, 'host': host, 'suite': 'smoke',
            'operation': OPERATION, 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'installed', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'release-owned-macos-desktop',
            'assertions': [assertion(name) for name in names],
            'parameters': {'system': 'Darwin', 'display': 'macos-console', 'backend': 'winit-software',
                           'profile': 'macos-1160x820', 'input_channel': 'pid-coregraphics',
                           'screenshots': [] if workflow else list(SCREENSHOTS), 'close_protocol': 'AXPress',
                           'application_signals': 'forbidden'}}


def macos_controls(case, inputs, identity, state):
    files = case.recipe['key'].split('/')[-1] if case.recipe['id'] == 'S10' else None
    expected = macos_controls_recipe('macos', workflow=files)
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
    if not files:
        try:
            capture = MacWindowCapture(environment)
        except (AttributeError, OSError):
            case.block('display', {'capability': 'macos-window-capture'})
        if not os.access(CAPTURE, os.X_OK) or not capture.approved():
            case.block('display', {'capability': 'macos-window-capture', 'reason': 'screen-recording-unavailable'})
        case.check('window-capture-approved', True)
    root = case.work / 'desktop'
    root.mkdir(mode=0o700)
    completed, images, counts, confirmed = [], {}, {}, []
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
            with owner.delivery.watch(owner):
                counts = owner.delivery.counts
                if files:
                    confirm_file_input(ui, environment['HOME'], confirmed)
                    ui.click(724, 36)
                    exercise_files(ui, files, case.work / 'payload', completed)
                else:
                    forms = MacDesktopForms(ui, read_window, environment['HOME'])
                    completed, images = forms.completed, forms.images
                    forms.run()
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
        if files:
            cleanup = cleanup_private_trees(case, names=('payload',)) if clean else {'clean': False}
            case.add_evidence('private-file-cleanup', cleanup)
            if clean and not cleanup['clean']:
                case.retained.append({'kind': 'desktop-files', 'operation': str(case.work), 'reason': 'protocol'})
        if clean and result['status'] == 'blocked' and not observed.get('process'):
            case.block('display', {'capability': 'macos-desktop-session', 'reason': result['reason']})
        case.check('owned-window-visible', owned_window(observed))
        case.check('focused-window-confirmed', observed['focused_window'] and observed['software_backend_requested'])
        closed = clean and observed['normal_close_sent'] and observed['desktop_exit'] == 0
        if closed and error == 'PermissionError':
            case.block('display', {'capability': 'macos-window-input-or-capture'})
        if files:
            for index, choice in enumerate(('light', 'dark')):
                case.check(choice + '-setting-saved', confirmed[index:index + 1] == [choice],
                           failure_reason='timeout' if error == 'TimeoutError' else 'assertion')
        for index, name in enumerate(WORKFLOWS[files] if files else STEPS):
            case.check(name, completed[index:index + 1] == [name],
                       failure_reason='timeout' if error in {'TimeoutError', 'TimeoutExpired'} else 'assertion')
            if name in SCREENSHOTS and name in images:
                case.add_screenshot(name, images[name])
        if files:
            clicks = 13 if files == 'file-round-trip' else 9
            case.check('native-input-delivered', counts.get('mouse_down') == counts.get('mouse_up') == clicks
                       and counts.get('keyboard', 0) > 0)
            case.check('private-files-removed', cleanup['clean'])
        else:
            case.check('native-input-delivered', counts == DELIVERY)
            case.check('screenshots-complete', tuple(images) == SCREENSHOTS)
        case.check('original-desktop-closed', closed)
        case.check('desktop-run-passed', result['status'] == 'passed')
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        if result and result['cleanup'] == 'clean' and not result['retained']:
            case.cleanup = 'retained' if case.retained else 'clean'
        else:
            case.cleanup = 'retained'
            for item in (result or {}).get('retained', []) or [{}]:
                case.retained.append({'kind': 'desktop-process', 'operation': str(root), 'reason': 'protocol', **item})
