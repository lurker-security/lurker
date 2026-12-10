"""Check native Wayland evidence against one admitted application process."""

import unittest

from lurker_lab.suites.wayland_window import owned_wayland_window, software_toplevel_presented, wayland_input_events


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

    def test_wayland_trace_counts_received_keys_and_close_events(self):
        trace = (b'[  91.532] wl_keyboard@8.key(51, 60, 15, 1)\n'
                 b'[  91.671] wl_keyboard#8.key(52, 61, 15, 0)\n'
                 b'[  91.681] -> zwp_virtual_keyboard_v1#11.key(62, 15, 0)\n'
                 b'[  92.273]  -> xdg_toplevel#7.close()\n'
                 b'[  92.274] xdg_toplevel#7.close()\n')
        self.assertEqual(wayland_input_events(trace), {'keys': [[15, 1], [15, 0]], 'sent': [[15, 0]], 'closes': 1})

    def test_shared_memory_buffer_must_be_attached_to_the_application_toplevel(self):
        trace = (b'[ 100.0] -> xdg_wm_base#3.get_xdg_surface(new id xdg_surface#11, wl_surface#10)\n'
                 b'[ 100.1] -> xdg_surface#11.get_toplevel(new id xdg_toplevel#12)\n'
                 b'[ 100.2] -> wl_shm_pool#13.create_buffer(new id wl_buffer#14, 0, 800, 600, 3200, 0)\n'
                 b'[ 100.3] -> wl_surface#15.attach(wl_buffer#14, 0, 0)\n')
        self.assertFalse(software_toplevel_presented(trace))
        self.assertTrue(software_toplevel_presented(trace + b'[ 100.4] -> wl_surface#10.attach(wl_buffer#14, 0, 0)\n'))
        self.assertFalse(software_toplevel_presented(trace + b'[ 100.4] -> wl_surface#10.attach(wl_buffer#19, 0, 0)\n'))
