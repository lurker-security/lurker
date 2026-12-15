"""Check native Wayland evidence against one admitted application process."""

import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.desktop.wayland_desktop import DisplayUnavailable, run_wayland_desktop
from lurker_lab.suites.desktop.wayland_recipe import wayland_recipe
from lurker_lab.suites.desktop.wayland_window import owned_wayland_window, software_toplevel_presented, wayland_input_events


class WaylandWindowTests(unittest.TestCase):
    def test_only_the_original_process_can_prove_an_xdg_toplevel(self):
        view = {'pid': 25, 'id': 9, 'name': 'Lurker', 'type': 'con', 'visible': True, 'shell': 'xdg_shell',
                'rect': {'x': 0, 'y': 0, 'width': 800, 'height': 600}}
        tree = {'type': 'root', 'nodes': [{'nodes': [view]}]}
        self.assertEqual(owned_wayland_window(tree, 25),
                         {'id': 9, 'pid': 25, 'title': 'Lurker', 'shell': 'xdg_shell', 'size': [800, 600]})
        self.assertIsNone(owned_wayland_window(tree, 26))
        with self.assertRaisesRegex(ValueError, 'visible native Wayland'):
            owned_wayland_window({'type': 'root', 'nodes': [view | {'shell': 'xwayland'}]}, 25)
        with self.assertRaisesRegex(ValueError, 'more than one'):
            owned_wayland_window({'type': 'root', 'nodes': [view, view]}, 25)

    def test_wayland_trace_counts_wall_clock_timestamps(self):
        trace = (b'[18:39:15.862933] {Default Queue}  -> zwp_virtual_keyboard_v1#5.key(0, 1, 1)\n'
                 b'[18:39:16.064745] {Default Queue}  -> zwp_virtual_keyboard_v1#5.key(0, 1, 0)\n'
                 b'[18:39:15.863087] {Default Queue} wl_keyboard#32.key(36, 0, 1, 1)\n'
                 b'[18:39:16.064928] {Default Queue} wl_keyboard#32.key(37, 0, 1, 0)\n'
                 b'[18:39:16.065094] {Default Queue} xdg_toplevel#9.close()\n')
        self.assertEqual(wayland_input_events(trace),
                         {'keys': [[1, 1], [1, 0]], 'sent': [[1, 1], [1, 0]], 'closes': 1})

    def test_wayland_trace_counts_received_keys_and_close_events(self):
        trace = (b'[  91.532] wl_keyboard@8.key(51, 60, 15, 1)\n'
                 b'[  91.671] wl_keyboard#8.key(52, 61, 15, 0)\n'
                 b'[  91.681] -> zwp_virtual_keyboard_v1#11.key(62, 15, 0)\n'
                 b'[  92.273]  -> xdg_toplevel#7.close()\n'
                 b'[  92.274] xdg_toplevel#7.close()\n')
        self.assertEqual(wayland_input_events(trace), {'keys': [[15, 1], [15, 0]], 'sent': [[15, 0]], 'closes': 1})

    def test_queue_labels_preserve_native_input_direction_and_skip_discarded_messages(self):
        trace = (b'[ 575239.895] {Default Queue}  -> zwp_virtual_keyboard_v1#5.key(0, 1, 1)\n'
                 b'[ 575239.958] {Default Queue}  -> zwp_virtual_keyboard_v1#5.key(0, 1, 0)\n'
                 b'[ 575240.120] {Event Queue} wl_keyboard#8.key(1, 2, 1, 1)\n'
                 b'[ 575240.121] {Event Queue} discarded wl_keyboard#8.key(1, 2, 1, 0)\n'
                 b'[ 575240.122] {Event Queue} wl_keyboard#8.key(2, 3, 1, 0)\n'
                 b'[ 575240.150] {Event Queue} xdg_toplevel#7.close()\n')
        self.assertEqual(wayland_input_events(trace), {'keys': [[1, 1], [1, 0]], 'sent': [[1, 1], [1, 0]], 'closes': 1})

    def test_two_native_keyboards_report_one_event_when_their_serials_match(self):
        trace = (b'[ 1952898.151] wl_keyboard#36.key(35, 0, 1, 1)\n'
                 b'[ 1952898.183] wl_keyboard#32.key(35, 0, 1, 1)\n'
                 b'[ 1953098.614] wl_keyboard#36.key(36, 0, 1, 0)\n'
                 b'[ 1953099.258] wl_keyboard#32.key(36, 0, 1, 0)\n')
        self.assertEqual(wayland_input_events(trace)['keys'], [[1, 1], [1, 0]])
        with self.assertRaisesRegex(ValueError, 'same native input serial twice'):
            wayland_input_events(trace + b'[ 1953100.100] wl_keyboard#32.key(36, 0, 1, 0)\n')
        self.assertEqual(wayland_input_events(trace.splitlines()[-1])['keys'], [[1, 0]])

    def test_shared_memory_buffer_must_be_attached_to_the_application_toplevel(self):
        trace = (b'[ 100.0] -> xdg_wm_base#3.get_xdg_surface(new id xdg_surface#11, wl_surface#10)\n'
                 b'[ 100.1] -> xdg_surface#11.get_toplevel(new id xdg_toplevel#12)\n'
                 b'[ 100.2] -> wl_shm_pool#13.create_buffer(new id wl_buffer#14, 0, 800, 600, 3200, 0)\n'
                 b'[ 100.3] -> wl_surface#15.attach(wl_buffer#14, 0, 0)\n')
        self.assertFalse(software_toplevel_presented(trace))
        attached = trace + b'[ 100.4] -> wl_surface#10.attach(wl_buffer#14, 0, 0)\n'
        commit = b'[ 100.5] -> wl_surface#10.commit()\n'
        self.assertFalse(software_toplevel_presented(attached))
        self.assertTrue(software_toplevel_presented(attached + commit))
        self.assertFalse(software_toplevel_presented(attached + commit.replace(b'#10', b'#15')))
        for replacement in (b'wl_surface#10.attach(wl_buffer#19, 0, 0)', b'wl_surface#10.attach(nil, 0, 0)',
                            b'wl_surface#10.destroy()', b'wl_buffer#14.destroy()', b'xdg_toplevel#12.destroy()'):
            self.assertFalse(software_toplevel_presented(attached + b'[ 100.4] -> ' + replacement + b'\n' + commit))
        self.assertTrue(software_toplevel_presented(attached + commit + b'[ 100.6] xdg_toplevel#12.close()', closed=True))
        self.assertFalse(software_toplevel_presented(attached + commit + b'[ 100.6] xdg_toplevel#22.close()', closed=True))

    def test_l07_requires_its_native_window_input_normal_close_and_clean_session(self):
        recipe = wayland_recipe('archlinux')
        owner = {'token': 'original'}
        identity = SimpleNamespace(host_id='archlinux', system='Linux', uid=os.getuid())
        case = Mock(recipe=recipe, planned={'key': recipe['key']}, retained=[])
        state = {'package_transaction': {'lock': owner}}
        inputs = SimpleNamespace(source=Path('/original'), environment={'PATH': '/usr/bin'})
        session = Mock(app=SimpleNamespace(pid=100), runtime=Path('/tmp/original-wayland'))
        session.wait_for.return_value = True
        session.input.return_value = {'sent': [[1, 1], [1, 0]], 'received': [[1, 1], [1, 0]]}
        session.close_app.return_value = 0
        session.events.return_value = {'keys': [[1, 1], [1, 0]], 'sent': [], 'closes': 1}
        session.cleanup.return_value = True
        with (patch('lurker_lab.suites.desktop.wayland_desktop.platform.system', return_value='Linux'),
              patch('lurker_lab.suites.desktop.wayland_desktop.installed_desktop') as admitted,
              patch('lurker_lab.suites.desktop.wayland_desktop.shutil.which', return_value=str(Path(__file__).resolve())),
              patch('lurker_lab.suites.desktop.wayland_desktop.root_path', return_value=Path('/usr/bin/sway')),
              patch('lurker_lab.suites.desktop.wayland_desktop.sha256_file', return_value='a' * 64),
              patch('lurker_lab.suites.desktop.wayland_desktop.private_environment', return_value={}),
              patch('lurker_lab.suites.desktop.wayland_desktop.software_toplevel_presented', return_value=True),
              patch('lurker_lab.suites.desktop.wayland_desktop.owned_wayland_window', return_value=None),
              patch('lurker_lab.suites.desktop.wayland_desktop.installed_package_unchanged',
                    return_value={'bytes_match': True, 'admin_owned': True}),
              patch('lurker_lab.suites.desktop.wayland_desktop.PrivateWaylandDesktop', return_value=session)):
            def admit(current, original):
                current.check('installed-artifact-match', True)
                current.check('installed-desktop-admitted', True)
                return {'path': '/usr/lib/lurker/bin/lurker-desktop'}
            admitted.side_effect = admit
            session.start_server.side_effect = DisplayUnavailable()
            case.block.side_effect = DisplayUnavailable()
            with self.assertRaises(DisplayUnavailable):
                run_wayland_desktop(case, inputs, identity, state, owner)
            case.block.assert_called_once_with('display', {'capability': 'private-wayland-compositor'})
            session.start_app.assert_not_called()
            session.cleanup.assert_called_once()
            case.reset_mock()
            session.reset_mock()
            session.start_server.side_effect = None
            run_wayland_desktop(case, inputs, identity, state, owner)
        self.assertEqual([call.args for call in case.check.call_args_list],
                         [(row['id'], True) for row in recipe['assertions']])
        self.assertEqual(case.cleanup, 'clean')
        session.close_app.assert_called_once()
        session.cleanup.assert_called_once()
