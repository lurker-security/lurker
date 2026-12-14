"""Original-child and journal admission on private native X11 control displays."""

import platform
import subprocess
import time
import unittest

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.suites.x11_input_owner import DesktopInputUnavailable, X11InputOwner
import test_x11_input_native as controls


@unittest.skipUnless(platform.system() in {'Linux', 'FreeBSD', 'NetBSD', 'OpenBSD', 'DragonFly'}
                     and all(controls.controls.tool(name) for name in ('cc', 'Xvfb', 'xauth', 'xdotool')),
                     'native Unix X11 input tools are required; Mac excluded')
class NativeX11InputOwnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        controls.NativeX11InputControls.setUpClass.__func__(cls)

    setUp = controls.NativeX11InputControls.setUp
    launch = controls.NativeX11InputControls.launch
    close = controls.NativeX11InputControls.close

    def record(self, path):
        return {'path': str(path), 'sha256': sha256_file(path)}

    def birth(self, process):
        return {'pid': process.pid, 'signature': process_identity(process.pid, 'UTC'), 'signature_tz': 'UTC'}

    def owner(self, app, window, *, track=None, app_birth=None, binary=None):
        self.tracked = []

        def journal(process, record):
            self.assertEqual(record['pid'], process.pid)
            self.assertIsNone(process.poll())
            self.tracked.append(record)
            atomic_json(self.directory / 'input-processes.json', {'processes': self.tracked})

        def query(role, argv, *, timeout, control=None):
            self.assertIn(role, {'input-window', 'create-control-state', 'manage-control-state'})
            result = subprocess.run(argv, env=self.environment, input=control, capture_output=True, timeout=timeout)
            return result.returncode, result.stdout

        selected = {name: self.record(controls.controls.tool(name)) for name in ('xdotool', 'Xvfb', 'xauth')}
        owner = X11InputOwner(application=(app, app_birth or self.birth(app)), server=(self.server, self.birth(self.server)),
                              window=window, tools=selected, binary=self.record(binary or self.input_window),
                              observer=self.record(self.observer), cwd=self.directory,
                              environment={key: self.environment[key] for key in ('PATH', 'DISPLAY', 'XAUTHORITY')},
                              deadline=time.monotonic() + 30, query=query, track=track or journal)

        def drain():
            until = time.monotonic() + 5
            while not owner.pump(0.05):
                self.assertLess(time.monotonic(), until, 'original native input command did not terminate')
        self.addCleanup(drain)
        return owner

    def test_original_app_and_display_receive_private_text_only_after_journal_admission(self):
        secret = b'Private-owner-native-input-21931!'
        app, window = self.launch(secret + b'\t')
        owner = self.owner(app, window)
        owner.dispatch({'action': 'text', 'text': secret})
        owner.dispatch({'action': 'key', 'key': 'tab'})
        self.assertEqual(len(self.tracked), 2)
        self.assertEqual([item['status'] for item in owner.observations], ['passed', 'passed'])
        self.assertEqual(owner.retained, [])
        self.assertEqual(self.close(app)['typed_match'], True)
        for path in self.directory.iterdir():
            if path.is_file():
                self.assertNotIn(secret, path.read_bytes())
                self.assertNotIn(secret.hex().encode(), path.read_bytes())

    def test_replaced_original_birth_prevents_any_input_launch(self):
        app, window = self.launch(b'untyped-control')
        birth = self.birth(app) | {'signature': 'different original birth'}
        owner = self.owner(app, window, app_birth=birth)
        with self.assertRaisesRegex(DesktopInputUnavailable, 'original-process-changed'):
            owner.dispatch({'action': 'click', 'x': 20, 'y': 30})
        self.assertEqual(self.tracked, [])
        self.assertEqual(self.close(app)['clicks'], 0)

    def test_failed_journal_withholds_input_and_drains_the_original_gated_child(self):
        app, window = self.launch(b'private-uncommitted-text')

        def refused(process, record):
            self.tracked.append(record)
            raise OSError('control journal is unavailable')

        owner = self.owner(app, window, track=refused)
        with self.assertRaises(OSError):
            owner.dispatch({'action': 'text', 'text': b'private-uncommitted-text'})
        self.assertEqual(len(self.tracked), 1)
        with self.assertRaisesRegex(DesktopInputUnavailable, 'prior-command-unresolved'):
            owner.dispatch({'action': 'click', 'x': 20, 'y': 30})
        until = time.monotonic() + 5
        while not owner.pump(0.05):
            self.assertLess(time.monotonic(), until)
        self.assertEqual(owner.retained, [])
        marker = self.close(app)
        self.assertEqual((marker['typed_match'], marker['clicks']), (False, 0))

    def test_changed_window_identity_prevents_pointer_dispatch(self):
        app, window = self.launch(b'untyped-control')
        owner = self.owner(app, window | {'window': '0x123456'})
        with self.assertRaisesRegex(DesktopInputUnavailable, 'window-changed'):
            owner.dispatch({'action': 'click', 'x': 20, 'y': 30})
        self.assertEqual(self.tracked, [])
        self.assertEqual(self.close(app)['clicks'], 0)

    def test_checkpoint_requires_the_same_responsive_form_and_exact_focused_selection(self):
        app = controls.controls.NativeX11ProbeTests.launch(self, 'form')
        code, window = controls.controls.NativeX11ProbeTests.observe(self, app, 'identity')
        self.assertEqual(code, 0)
        owner = self.owner(app, window, binary=self.fixture)
        self.assertEqual(owner.checkpoint(), {'window': window, 'selection_verified': False, 'input_count': 0})
        owner.dispatch({'action': 'focus'})
        self.assertEqual(owner.checkpoint(expected_selection=b'private-field'),
                         {'window': window, 'selection_verified': True, 'input_count': 1})
        with self.assertRaises(DesktopInputUnavailable):
            owner.checkpoint(expected_selection=b'private-fiel')
        with self.assertRaisesRegex(DesktopInputUnavailable, 'prior-command-unresolved'):
            owner.dispatch({'action': 'click', 'x': 20, 'y': 30})
        self.assertEqual(len(self.tracked), 1)
        self.assertNotIn('private-field', repr(owner.states))
        self.assertEqual(controls.controls.NativeX11ProbeTests.observe(self, app, 'close')[0], 0)
        self.assertEqual(app.wait(timeout=5), 0)

    def test_checkpoint_rejects_other_geometry_before_input(self):
        app = controls.controls.NativeX11ProbeTests.launch(self, 'normal')
        code, window = controls.controls.NativeX11ProbeTests.observe(self, app, 'identity')
        self.assertEqual(code, 0)
        owner = self.owner(app, window, binary=self.fixture)
        with self.assertRaisesRegex(DesktopInputUnavailable, 'layout-unavailable'):
            owner.checkpoint()
        self.assertEqual((owner.states, self.tracked), ([], []))
        self.assertEqual(controls.controls.NativeX11ProbeTests.observe(self, app, 'close')[0], 0)
        self.assertEqual(app.wait(timeout=5), 0)

    def test_fixed_create_projection_retains_the_original_window_binding_and_saves_no_pixels(self):
        app = controls.controls.NativeX11ProbeTests.launch(self, 'create-matches')
        code, window = controls.controls.NativeX11ProbeTests.observe(self, app, 'identity')
        self.assertEqual(code, 0)
        owner = self.owner(app, window, binary=self.fixture)
        deadline = time.monotonic() + 3
        while True:
            state = owner.linux_create_state()
            if state['confirmation'] == 'matches' or time.monotonic() >= deadline:
                break
            time.sleep(0.025)
        self.assertEqual(state, {'light_palette': True, 'create_enabled': True, 'create_disabled': False,
                                 'confirmation': 'matches'})
        self.assertEqual(owner.states[-1]['window']['pid'], app.pid)
        self.assertEqual(owner.states[-1]['window']['window'], window['window'])
        self.assertEqual(self.tracked, [])
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(controls.controls.NativeX11ProbeTests.observe(self, app, 'close')[0], 0)
        self.assertEqual(app.wait(timeout=5), 0)

    def test_fixed_create_projection_refuses_an_incompatible_window_before_pixel_sampling(self):
        app, window = self.launch(b'untyped-control')
        owner = self.owner(app, window)
        with self.assertRaisesRegex(DesktopInputUnavailable, 'create-layout-unavailable'):
            owner.linux_create_state()
        self.assertEqual(owner.states, [])
        self.assertEqual(self.tracked, [])
        self.assertEqual(self.close(app)['typed_match'], False)

    def test_manage_projection_binds_original_window_and_known_control_states(self):
        for mode, volume, unlock, lock in (('manage-empty-disabled', 'empty', 'disabled', False),
                                          ('manage-collapsed', 'one-rw-collapsed', 'unavailable', False),
                                          ('manage-expanded', 'one-rw-expanded', 'unavailable', True)):
            with self.subTest(mode=mode):
                app = controls.controls.NativeX11ProbeTests.launch(self, mode)
                code, window = controls.controls.NativeX11ProbeTests.observe(self, app, 'identity')
                self.assertEqual(code, 0)
                owner = self.owner(app, window, binary=self.fixture)
                expected = {'light_palette': True, 'manage_selected': True, 'volume_state': volume,
                            'unlock_state': unlock, 'lock_enabled': lock}
                deadline = time.monotonic() + 3
                while True:
                    state = owner.linux_manage_state()
                    if state == expected or time.monotonic() >= deadline:
                        break
                    time.sleep(0.025)
                self.assertEqual(state, expected)
                self.assertTrue(owner.states[-1]['completed'])
                self.assertEqual(owner.states[-1]['window']['pid'], app.pid)
                self.assertEqual(owner.states[-1]['window']['window'], window['window'])
                self.assertEqual((self.tracked, list(self.directory.iterdir())), ([], []))
                self.assertEqual(controls.controls.NativeX11ProbeTests.observe(self, app, 'close')[0], 0)
                self.assertEqual(app.wait(timeout=5), 0)
                self.marker.unlink()

    def test_other_view_is_unrecognized_without_a_pixel_file_or_input_dispatch(self):
        app = controls.controls.NativeX11ProbeTests.launch(self, 'create-empty')
        code, window = controls.controls.NativeX11ProbeTests.observe(self, app, 'identity')
        self.assertEqual(code, 0)
        owner = self.owner(app, window, binary=self.fixture)
        state = owner.linux_manage_state()
        self.assertEqual(state['volume_state'], 'unrecognized')
        self.assertFalse(owner.states[-1]['completed'])
        with self.assertRaisesRegex(DesktopInputUnavailable, 'control-state-unsettled'):
            owner.dispatch({'action': 'text', 'text': b'withheld-unsettled-input'})
        self.assertEqual((self.tracked, list(self.directory.iterdir())), ([], []))
        self.assertEqual(controls.controls.NativeX11ProbeTests.observe(self, app, 'close')[0], 0)
        self.assertEqual(app.wait(timeout=5), 0)

    def test_manage_projection_refuses_changed_window_identity_before_sampling(self):
        app, window = self.launch(b'untyped-control')
        owner = self.owner(app, window | {'window': '0x123456'})
        with self.assertRaisesRegex(DesktopInputUnavailable, 'window-changed'):
            owner.linux_manage_state()
        self.assertEqual((owner.states, self.tracked), ([], []))
        self.assertFalse(self.close(app)['typed_match'])


if __name__ == '__main__':
    unittest.main()
