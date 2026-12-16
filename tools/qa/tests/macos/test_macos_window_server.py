from contextlib import nullcontext
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos import macos_window_server as mac


class MacWindowServerTest(unittest.TestCase):
    def setUp(self):
        self.server = mac.MacWindowServer.__new__(mac.MacWindowServer)
        self.enterContext(patch.object(mac, 'os', SimpleNamespace(
            getuid=lambda: 501, geteuid=lambda: 501, stat=lambda _: SimpleNamespace(st_uid=501))))
        self.server.owned = nullcontext
        self.server.session = lambda: 'session'
        self.values = {'kCGSSessionUserIDKey': 501, 'kCGSSessionOnConsoleKey': True, 'kCGSessionLoginDoneKey': True}
        self.server.session_value = lambda _, name: self.values.get(name)
        self.server.numeric = self.server.flag = lambda value: value
        self.server.trusted = lambda: True

    def test_active_console_and_current_user_are_required(self):
        self.assertIsNone(self.server.readiness(501))
        self.assertEqual(self.server.readiness(502), 'console-user-unavailable')
        for key in list(self.values):
            with patch.dict(self.values, {key: False}):
                self.assertEqual(self.server.readiness(501), 'inactive-login-session')
        self.values['CGSSessionScreenIsLocked'] = True
        self.assertEqual(self.server.readiness(501), 'console-locked')

    def test_focused_window_requires_same_pid_title_and_no_modal_sheet(self):
        server = self.server
        server.application = lambda pid: 'app'
        server.set_timeout = lambda *args: 0
        server.ax_type, server.array_type = 'AX', 'array'
        server.type_id = lambda item: 'array' if isinstance(item, list) else 'AX'
        server.count, server.item = len, lambda items, index: items[index]
        server.equal = lambda left, right: left == right
        server.string = lambda text: text

        def owner(_, ref):
            ref._obj.value = 42
            return 0

        server.ax_pid = owner
        attrs = {'AXWindows': ['original'], 'AXFrontmost': True, 'AXMinimized': False,
                 'AXTitle': 'Lurker', 'AXRole': 'AXWindow', 'AXFocusedWindow': 'original'}
        server.ax_value = lambda _, name: nullcontext(attrs.get(name))
        self.assertTrue(server.focused(42))
        self.assertFalse(server.focused(43))
        for key, replacement in (('AXWindows', ['original', 'other']), ('AXFrontmost', False),
                                 ('AXFocusedWindow', 'other'), ('AXMinimized', True), ('AXTitle', 'other'),
                                 ('AXRole', 'AXSheet'), ('AXSheets', ['modal'])):
            with self.subTest(key=key), patch.dict(attrs, {key: replacement}):
                self.assertFalse(server.focused(42))
        server.trusted = Mock(return_value=False)
        self.assertFalse(server.focused(42))
