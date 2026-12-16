"""Exercise unequal confirmation in the installed Mac Create form."""

import os
from pathlib import Path
import platform
import secrets
import subprocess

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.desktop.desktop_mismatch_driver import private_home_state
from lurker_lab.suites.desktop.desktop_mismatch_recipe import macos_desktop_mismatch_recipe
from lurker_lab.suites.packages.installed import installed_under_lock, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .macos_desktop_smoke import installed_desktop, owned_window
from .macos_guard import trusted_path
from .macos_helper_observer import MacHelperObserver
from .macos_smoke import capture_state
from .macos_storage_controls import MacStorageControls, admit_input
from .macos_window_input import MacWindowInput
from .macos_window_lifecycle import run_desktop
from .macos_window_server import MacWindowServer


def empty_target(path):
    if not path.is_absolute() or path != path.resolve(strict=True) or not str(path).isprintable():
        raise ValueError('Mac desktop mismatch requires a canonical private target')
    info = path.lstat()
    if private_home_state(path):
        raise ValueError('Mac desktop mismatch requires an empty target')
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns


def mismatch_input(ui, directory, original):
    first, second = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    if first == second:
        raise ValueError('Mac desktop mismatch needs two different values')
    source = directory / 'refused.dmg'
    ui.create(source, first, second)
    ui.replace(first, advance=False)
    ui.replace(second, advance=False)
    if empty_target(directory) != original:
        raise ValueError('Mac desktop mismatch target changed before submission')
    # Attempt the button only with unequal confirmation. Exercise the form's
    # keyboard validation path too, even when the button is disabled.
    ui.submit('mismatch')
    ui.verify()
    # One down/up pair per character, six Tabs, seven Command-A chords
    # and one Command-Return chord. The tap records no text or key codes.
    characters = len(str(directory) + '/') + len(source.name) + len('0.5') + 2 * (len(first) + len(second))
    return {'keyboard': 2 * characters + 6 * 2 + 8 * 4, 'mouse_down': 1, 'mouse_up': 1}


def macos_desktop_mismatch(case, inputs, identity, state, owner):
    expected = macos_desktop_mismatch_recipe()
    if (identity.host_id != 'macos' or identity.system != 'Darwin' or platform.system() != 'Darwin'
            or not 0 < os.getuid() == os.geteuid() == identity.uid or case.status != 'PASS' or case.retained
            or case.recipe != expected or case.planned['key'] != expected['key'] or not installed_under_lock(state, owner)
            or owner.get('uid') != identity.uid or owner.get('host_id') != identity.host_id
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot
            or inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256):
        raise ValueError('Mac desktop mismatch requires the original login, frozen suite and package lock')
    case.guard()
    desktop = installed_desktop(case, state) | {'uid': identity.uid}
    helper = Path(desktop['binary']).with_name('lurker-helper')
    record = state['installed']['files'].get('Contents/MacOS/lurker-helper', {})

    def admitted_helper():
        return record.get('mode') == 0o755 and sha256_file(trusted_path(helper)) == record.get('sha256')

    case.check('installed-helper-admitted', admitted_helper())
    server = MacWindowServer()
    admit_input(case, server, identity.uid)
    environment = private_environment(case, inputs)
    _, before = capture_state(case, inputs, environment, 'storage-before')
    if not before['valid'] and not case.retained:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', before['valid'] and not case.retained)

    home = private_home_state(environment['HOME'])
    directory, root = case.work / 'target', case.work / 'desktop'
    directory.mkdir(mode=0o700)
    root.mkdir(mode=0o700)
    original = empty_target(directory)
    entered = delivered = False

    def workflow(child, window):
        nonlocal entered, delivered
        try:
            observer.wait_refresh(child.pid)
            input_owner = MacWindowInput(server, child, desktop['binary'], window)
            ui = MacStorageControls(input_owner, desktop['sha256'])
            with input_owner.delivery.watch(input_owner):
                expected_counts = mismatch_input(ui, directory, original)
                entered = True
            counts = input_owner.delivery.counts
            case.add_evidence('mac-input-delivery', counts)
            delivered = counts == expected_counts
            return delivered
        except Exception as error:
            case.add_evidence('mac-input-error', {'error_type': type(error).__name__})
            return False

    proof = result = None
    observed, closed = {}, False
    controller = server.executable(os.getpid())
    if not controller:
        case.block('setup', {'capability': 'macos-observer-controller'})
    with MacHelperObserver(desktop['binary'], helper, case.recipe['timeout_seconds'], controller=controller) as observer:
        if observer.terminal.wait(0.5) or observer.process.poll() is not None:
            case.block('setup', {'capability': 'macos-helper-eslogger'})
        case.cleanup = 'unknown'
        try:
            if not admitted_helper():
                raise ValueError('Mac helper changed before the first control')
            first = observer.control(environment)
            result = run_desktop(desktop, root, server, workflow=workflow, environment=environment)
            observed = result['observations']
            case.add_evidence('desktop-input', result)
            closed = (owned_window(observed) and observed['normal_close_sent'] and observed['desktop_exit'] == 0
                      and result['cleanup'] == 'clean' and not result['retained'])
            if closed and admitted_helper():
                second = observer.control(environment)
                proof = observer.finish(observed['process']['pid'], [], controls=(first, second))
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            case.add_evidence('mac-observation-error', {'error_type': type(error).__name__})
    case.add_evidence('helper-execution', proof or {'valid': False})
    try:
        target_same = empty_target(directory) == original
    except (OSError, ValueError):
        target_same = False
    try:
        home_same = private_home_state(environment['HOME']) == home
    except (OSError, ValueError):
        home_same = False
    same = False
    try:
        case.check('owned-window-visible', result is not None and owned_window(observed))
        case.check('focused-window-confirmed', observed['focused_window'] and observed['software_backend_requested'])
        case.check('private-input-completed', entered)
        case.check('mismatch-submit-delivered', delivered)
        case.check('target-directory-preserved', target_same)
        case.check('private-home-unchanged', home_same)
        case.check('original-desktop-closed', closed)
        case.check('helper-execution-absence', proof is not None and proof['desktop_helper_executions'] == 0)
        case.check('helper-processes-closed', proof['control_executions'] == proof['control_exits'] == 2)
        case.check('desktop-mismatch-passed', result['status'] == 'passed')
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        if proof and target_same and home_same:
            _, after = capture_state(case, inputs, environment, 'storage-after', cleanup=True)
            same = after == before and not case.retained
        case.cleanup = 'clean' if same else 'retained'
        if not same and not case.retained:
            pending = {'kind': 'desktop-mismatch', 'operation': str(case.work), 'reason': 'protocol'}
            if observer.control_child is not None and observer.control_child.poll() is None:
                pending['pid'] = observer.control_child.pid
            case.retained.append(pending)
    case.check('storage-unchanged', same)
