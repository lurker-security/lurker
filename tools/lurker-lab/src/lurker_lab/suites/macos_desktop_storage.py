"""Exercise the shipping Mac desktop on one owned, encrypted Apple image."""

import os
from pathlib import Path
import platform
import secrets
import subprocess

from lurker_lab.common.records import sha256_file
from .desktop_mismatch_driver import private_home_state
from .desktop_storage_recipe import desktop_handoff_recipe, desktop_storage_recipe
from .installed import installed_under_lock
from .installed_helper import installed_package_unchanged
from .macos_desktop_smoke import installed_desktop, owned_window
from .macos_guard import trusted_path
from .macos_helper_observer import MacHelperObserver
from .macos_start_text import approved_capture_probe, build_capture_probe, capture_approved
from .macos_storage_controls import MacStorageControls
from .macos_storage_smoke import MacStorageLifecycle
from .macos_window_input import MacWindowInput
from .macos_window_lifecycle import run_desktop
from .macos_window_server import MacWindowServer
from .private_cleanup import cleanup_private_trees
from .storage_commands import STORAGE_COMMANDS
from .storage_smoke import storage_original_command_terminal


WRITABLE = ('one-rw-collapsed', 'one-rw-expanded')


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
        blocked = self.server.readiness(self.identity.uid)
        if not blocked and not self.server.post_approved():
            blocked = 'posted-input-approval-unavailable'
        if not blocked and not self.server.listen_approved():
            blocked = 'input-monitoring-approval-unavailable'
        if not blocked and not self.server.screen_capture_approved():
            blocked = 'screen-recording-approval-unavailable'
        if blocked:
            case.block('display', {'capability': 'macos-desktop-session', 'reason': blocked})
        self.directory = case.work / 'window-capture'
        try:
            self.compiled = build_capture_probe(self.directory, lambda argv: case.operation(
                'compile-display-observer', argv, case.work, self.environment, timeout_seconds=90))
        except (OSError, ValueError):
            case.check('display-observer-compiled', False, failure_reason='timeout' if case.retained else 'assertion')
        case.check('display-observer-compiled', True)
        case.add_evidence('display-observer', self.compiled)
        if not capture_approved(approved_capture_probe(self.compiled, self.directory)):
            case.block('display', {'capability': 'macos-control-screen-recording'})
        with MacHelperObserver(self.desktop['binary'], self.helper_path, case.recipe['timeout_seconds']) as self.observer:
            if self.observer.terminal.wait(0.5) or self.observer.process.poll() is not None:
                case.block('setup', {'capability': 'macos-helper-eslogger'})
            super().run()

    def action(self, name, before, point, observe, expected, *, cleanup=False):
        case = self.case
        case.guard()
        if (self.actions[len(self.phases):len(self.phases)+1] != (name,) or self.observer.terminal.is_set()
                or case.retained or self.pending):
            raise ValueError('Mac storage input lost its ordered helper observation')
        self.pending = True
        start = self.observer.mark()
        self.ui.click(*point)
        after = self.ui.wait(observe, *expected)
        self.phases.append((name, start, self.observer.mark()))
        self.pending = False
        case.add_evidence(name + '-ui', {'before': before, 'after': after, 'cleanup': cleanup})
        if not cleanup:
            case.check(name + '-input-completed', after in expected)
        return after

    def close_row(self, phase, *, cleanup=False):
        if self.observe('before-ui-close-' + phase, cleanup=cleanup) != self.volume:
            raise ValueError('Mac desktop lost its original mounted image')
        ui = self.ui
        if ui.wait(ui.manage, *WRITABLE) == 'one-rw-collapsed':
            ui.click(600, 180)
        before = ui.wait(ui.manage, 'one-rw-expanded')
        return self.action('close-' + phase, before, (1070, 245), ui.manage, ('empty-disabled',), cleanup=cleanup)

    def workflow(self, secret):
        ui, case = self.ui, self.case
        if not self.handoff:
            location, filename, password, confirm = ui.locate_create()
            ui.wait(ui.create, 'empty-disabled')
            ui.field(600, location, str(self.source.parent) + '/')
            ui.field(600, filename, self.source.name)
            ui.field(900, filename, '0.5')
            ui.field(600, password, secret)
            ui.field(600, confirm, secret)
            before = ui.wait(ui.create, 'matches-enabled')
            if os.path.lexists(self.source):
                raise ValueError('Mac desktop image target already exists')
            self.action('create', before, (1090, 788), ui.create, ('empty-disabled',))
            self.bind_created_image()

        ui.click(80, 159)
        ui.wait(ui.manage, 'empty-unavailable')
        ui.click(600, 530)
        for phase in (('append',) if self.handoff else ('write', 'append', 'verify')):
            ui.wait(ui.manage, 'empty-disabled')
            if not self.source_unchanged() or not self.detached('before-ui-open-' + phase):
                raise ValueError('Mac desktop requires its original detached image')
            ui.field(600, 492, str(self.source))
            ui.field(600, 630, secret)
            ui.field(600, 744, self.mountpoint)
            before = ui.wait(ui.manage, 'empty-enabled')
            opened = self.action('open-' + phase, before, (1070, 806), ui.manage, WRITABLE)
            self.observe_open(phase)
            case.check('open-' + phase + '-volume-list-updated', opened in WRITABLE)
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
            closed = self.close_row(phase)
            self.observe_close(phase)
            case.check('close-' + phase + '-volume-list-refreshed', closed == 'empty-disabled')
        if not self.handoff:
            case.check('source-identity-stable', self.source_unchanged())

    def desktop_phase(self, secret):
        error = None
        case = self.case
        self.pending = False

        def workflow(child, window):
            nonlocal error
            try:
                owner = MacWindowInput(self.server, child, self.desktop['binary'], window)
                self.ui = MacStorageControls(owner, self.compiled, self.directory, self.desktop['sha256'])
                with owner.delivery.watch(owner):
                    self.workflow(secret.decode('ascii'))
                return True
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
        closed = (owned_window(observed) and observed['normal_close_sent'] and observed['desktop_exit'] == 0
                  and result['cleanup'] == 'clean' and not result['retained'])
        proof = None
        if closed:
            try:
                proof = self.observer.finish(observed['process']['pid'], self.phases)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        case.add_evidence('helper-execution', proof or {'valid': False})
        self.released = closed and proof is not None and not self.pending
        if error is not None:
            if case.status == 'FAIL':
                raise error
            case.add_evidence('mac-desktop-error', {'error_type': type(error).__name__})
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
