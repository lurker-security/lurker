"""Exercise the shipping Mac desktop on one owned, encrypted Apple image."""

import os
from pathlib import Path
import platform
import secrets
import subprocess

from lurker_lab.common.formats.macos_images import native_plist
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.common.records import sha256_file
from lurker_lab.suites.desktop.desktop_mismatch_driver import private_home_state
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_handoff_recipe, desktop_storage_recipe
from lurker_lab.suites.packages.installed import installed_under_lock
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .macos_desktop_smoke import installed_desktop, owned_window
from .macos_guard import trusted_path
from .macos_helper_observer import MacHelperObserver
from .macos_helper_events import closed_helpers
from .macos_keyfile_case import ENGINE
from .macos_veracrypt_evidence import veracrypt_listing
from .macos_storage_controls import MacStorageControls, admit_input
from .macos_storage_smoke import MacStorageLifecycle
from .macos_window_input import MacWindowInput
from .macos_window_lifecycle import run_desktop
from .macos_window_server import MacWindowServer
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_commands import STORAGE_COMMANDS
from lurker_lab.suites.storage.storage_smoke import storage_original_command_terminal


def only_owned_volume(images, containers, other, source):
    """Exclude other rows before acting on the sole stock Manage item."""
    if not isinstance(images, list) or not isinstance(containers, list) or other:
        return False
    for container in containers:
        for volume in container.get('Volumes', []):
            if volume.get('FileVault') and not volume.get('Locked') and not volume.get('Roles'):
                return False
    active = [item for item in images if item.get('image-encrypted')]
    if source is None:
        return not active
    return (len(active) == 1 and active[0].get('image-path') == str(source)
            and active[0].get('writeable') is True and active[0].get('owner-uid', os.getuid()) == os.getuid())


class MacDesktopStorage(MacStorageLifecycle):
    def admit_frontend(self, owner):
        self.handoff = self.case.recipe['id'] == 'R06'
        cli = super().admit_frontend(owner) if self.handoff else None
        self.desktop = installed_desktop(self.case, self.state, cli=cli) | {'uid': self.identity.uid}
        self.helper_path = Path(self.desktop['binary']).with_name('lurker-helper')
        record = self.state['installed']['files'].get('Contents/MacOS/lurker-helper', {})
        valid = record.get('mode') == 0o755 and sha256_file(trusted_path(self.helper_path)) == record.get('sha256')
        self.case.check('installed-helper-admitted', valid)
        self.case.add_evidence('installed-helper', {'path': str(self.helper_path), 'sha256': record['sha256']})
        self.released = True
        self.phases = []
        self.actions = STORAGE_COMMANDS[3:5] if self.handoff else STORAGE_COMMANDS
        return cli

    def run(self):
        case = self.case
        self.server = MacWindowServer()
        admit_input(case, self.server, self.identity.uid)
        with MacHelperObserver(self.desktop['binary'], self.helper_path, case.recipe['timeout_seconds']) as self.observer:
            if self.observer.terminal.wait(0.5) or self.observer.process.poll() is not None:
                case.block('setup', {'capability': 'macos-helper-eslogger'})
            super().run()

    def row_matches(self, name, source=None, *, cleanup=False):
        images = native_plist(self.native(name + '-images', ['/usr/bin/hdiutil', 'info', '-plist'], cleanup=cleanup))
        apfs = native_plist(self.native(name + '-apfs', ['/usr/sbin/diskutil', 'apfs', 'list', '-plist'], cleanup=cleanup))
        engine, _ = administrator_file(self.helper_path.parents[2] / ENGINE,
                                       self.state['installed']['files'][ENGINE]['sha256'])
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        result = operation(name + '-vera', [engine, '-t', '--list', '--verbose', '--non-interactive'],
                           self.case.work, self.environment, timeout_seconds=30)
        if result['status'] != 'completed' or self.case.retained:
            raise ValueError('Mac volume registry unavailable')
        with Path(result['log']).open('rb') as stream:
            other = veracrypt_listing(result['exit'], stream.read(1024**2 + 1))
        return only_owned_volume(images.get('images'), apfs.get('Containers'), other, source)

    def action(self, name, dispatch, *, cleanup=False):
        case = self.case
        case.guard()
        if (self.actions[len(self.phases):len(self.phases)+1] != (name,) or self.observer.terminal.is_set()
                or case.retained or self.pending):
            raise ValueError('Mac storage input lost its ordered helper observation')
        self.pending = True
        self.input_step = name + '-submit'
        start = self.observer.mark()
        dispatch()
        self.input_step = name + '-helper'
        self.observer.wait_action(self.desktop_pid, start)
        self.input_step = name + '-dismiss'
        self.ui.dismiss()
        self.ui.verify()
        self.phases.append((name, start, self.observer.mark()))
        self.pending = False
        case.add_evidence(name + '-ui', {'input_delivered': True, 'helper_completed': True, 'cleanup': cleanup})
        if not cleanup:
            case.check(name + '-input-completed', True)

    def close_row(self, phase, *, cleanup=False):
        if (not self.source_unchanged() or not self.row_matches('row-' + phase, self.source, cleanup=cleanup)
                or self.observe('before-ui-close-' + phase, cleanup=cleanup) != self.volume):
            raise ValueError('Mac desktop lost its sole original mounted image')
        self.action('close-' + phase, lambda: self.ui.close_row(self.mountpoint), cleanup=cleanup)

    def workflow(self, secret):
        ui, case = self.ui, self.case
        if not self.row_matches('startup'):
            raise ValueError('Mac desktop requires an empty initial volume list')
        if not self.handoff:
            ui.create(self.source, secret, secret)
            if os.path.lexists(self.source):
                raise ValueError('Mac desktop image target already exists')
            self.action('create', lambda: ui.submit('create'))
            self.bind_created_image()

        for phase in (('append',) if self.handoff else ('write', 'append', 'verify')):
            if not self.source_unchanged() or not self.detached('before-ui-open-' + phase):
                raise ValueError('Mac desktop requires its original detached image')
            ui.unlock(self.source, secret, self.mountpoint)
            self.action('open-' + phase, lambda: ui.submit('unlock'))
            self.observe_open(phase)
            case.check('open-' + phase + '-volume-list-updated', self.row_matches('opened-' + phase, self.source))
            try:
                self.payload(phase)
                if phase == 'write':
                    self.payload('namespace')
            except Exception:
                if not case.retained:
                    try:
                        self.close_row(phase, cleanup=True)
                    except Exception as error:
                        case.add_evidence('failure-ui-close-refused', {'error_type': type(error).__name__})
                raise
            self.close_row(phase)
            self.observe_close(phase)
            case.check('close-' + phase + '-volume-list-refreshed', self.row_matches('closed-' + phase))
        if not self.handoff:
            case.check('source-identity-stable', self.source_unchanged())

    def desktop_phase(self, secret):
        error = None
        case = self.case
        self.pending = False
        self.input_step = 'admit-window'
        counts = None

        def workflow(child, window):
            nonlocal error, counts
            try:
                owner = MacWindowInput(self.server, child, self.desktop['binary'], window)
                self.desktop_pid = child.pid
                self.ui = MacStorageControls(owner, self.desktop['sha256'])
                counts = owner.delivery.counts
                self.input_step = 'before-submit'
                with owner.delivery.watch(owner):
                    self.workflow(secret.decode('ascii'))
                counts = owner.delivery.counts
                case.add_evidence('mac-input-delivery', counts)
                # Mount and unmount use five and three clicks. Create uses five.
                clicks = 8 if self.handoff else 29
                return counts['keyboard'] > 0 and counts['mouse_down'] == counts['mouse_up'] == clicks
            except Exception as failure:
                error = failure
                return False

        home = private_home_state(self.environment['HOME'])
        root = case.work / 'desktop'
        root.mkdir(mode=0o700)
        self.released = False
        result = run_desktop(self.desktop, root, self.server, workflow=workflow, environment=self.environment)
        case.add_evidence('desktop-input', result)
        observed = result['observations']
        closed = (owned_window(observed) and observed['focused_window'] and observed['normal_close_sent'] and observed['desktop_exit'] == 0
                  and result['cleanup'] == 'clean' and not result['retained'])
        proof = None
        if closed:
            try:
                proof = self.observer.finish(observed['process']['pid'], self.phases, refresh=False)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        case.add_evidence('helper-execution', proof or {'valid': False})
        self.released = closed and proof is not None and not self.pending
        if error is not None:
            if self.observer.finished is True and closed and not self.released:
                try:
                    _, _, exits = closed_helpers(self.observer.events, observed['process']['pid'])
                    case.add_evidence('mac-release', {'helper_exits': len(exits), 'desktop_exit': 0})
                    self.released = True
                except ValueError:
                    pass
            if case.status == 'FAIL':
                raise error
            details = {'error_type': type(error).__name__, 'step': self.input_step}
            if isinstance(counts, dict):
                details['input'] = {k: counts[k] for k in ('keyboard', 'mouse_down', 'mouse_up') if k in counts}
            if isinstance(self.observer.events, list):
                events = self.observer.events
                details.update(observer_valid=self.observer.finished is True, events=len(events),
                               helper_starts=sum(1 for e in events if e.parent and not e.refresh),
                               helper_exits=[e.status for e in events if not e.parent and not e.desktop_exit])
            case.add_evidence('mac-desktop-error', details)
            case.check(case.planned['assertions'][len(case.steps)], False)
        if result['status'] != 'passed':
            case.check(case.planned['assertions'][len(case.steps)], False)
        case.check('desktop-input-workflow-completed', tuple(name for name, _, _ in self.phases) == self.actions)
        case.check('original-desktop-closed', closed)
        case.check('helper-executions-proven', proof is not None and tuple(p['name'] for p in proof['phases']) == self.actions)
        case.check('helper-processes-closed', self.released and proof['helper_processes_exited'] >= len(self.actions))
        case.check('private-home-unchanged', private_home_state(self.environment['HOME']) == home)

    def cli_phase(self, phase, secret):
        self.frontend.command('open-' + phase, str(self.source), self.mountpoint, secret)
        self.observe_open(phase)
        self.payload(phase)
        if phase == 'write':
            self.payload('namespace')
        result = self.frontend.command('close-' + phase, str(self.source), self.mountpoint)
        self.case.check('close-' + phase + '-original-processes-terminal', storage_original_command_terminal(result))
        self.observe_close(phase)

    def exercise(self):
        secret = secrets.token_urlsafe(32).encode('ascii')
        case = self.case
        case.cleanup = 'unknown'
        if self.handoff:
            self.frontend.command('create', str(self.source), self.mountpoint, secret)
            self.bind_created_image()
            self.cli_phase('write', secret)
        self.desktop_phase(secret)
        if self.handoff:
            case.check('frontend-handoff-bound', self.frontend.binding == (str(self.source), self.mountpoint)
                       and self.source_unchanged() and self.detached('handoff-detached'))
            self.cli_phase('verify', secret)
            case.check('source-identity-stable', self.source_unchanged())
        installed = installed_package_unchanged(self.state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])

    def cleanup(self):
        if (not self.released or (self.source_identity is None and os.path.lexists(self.source))
                or self.source_identity is not None and not self.source_unchanged()):
            return {'clean': False, 'problem': 'unverified Mac desktop or image ownership'}
        if self.handoff and self.open_phase in ('write', 'verify'):
            return super().cleanup()
        if self.case.retained or not self.detached('desktop-final', cleanup=True):
            return {'clean': False, 'problem': 'Mac desktop image release unresolved'}
        return cleanup_private_trees(self.case) | {'inventory_restored': True}


def macos_desktop_storage(case, inputs, identity, state, archive, owner):
    expected = (desktop_handoff_recipe if case.recipe['id'] == 'R06' else desktop_storage_recipe)('macos')
    if (identity.host_id != 'macos' or identity.system != 'Darwin' or platform.system() != 'Darwin'
            or not 0 < os.getuid() == os.geteuid() == identity.uid or case.status != 'PASS' or case.retained
            or case.recipe != expected or case.planned['key'] != expected['key'] or not installed_under_lock(state, owner)
            or owner.get('uid') != identity.uid or owner.get('host_id') != identity.host_id
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot
            or inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256):
        raise ValueError('Mac desktop storage requires its assigned login, frozen suite and installed package lock')
    case.guard()
    MacDesktopStorage(case, inputs, identity, state, owner, archive).run()
