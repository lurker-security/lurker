"""Check the process list used to wait for desktop helpers."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.desktop.x11_input_owner import DesktopInputUnavailable, X11InputOwner


class DesktopChildTests(unittest.TestCase):
    def idle(self, output, *, code=0, system='DragonFly'):
        query = Mock(return_value=(code, output))
        owner = SimpleNamespace(application=SimpleNamespace(pid=123), _query=query)
        with patch('platform.system', return_value=system):
            idle = X11InputOwner.children_idle(owner)
        selection = ['-R', '-p', '123'] if system == 'DragonFly' else ['-ax']
        query.assert_called_once_with('desktop-children', ['/bin/ps', *selection, '-o', 'pid=', '-o', 'ppid='],
                                      timeout=5)
        return idle

    def test_dragonfly_selects_the_original_desktop_and_descendants(self):
        self.assertTrue(self.idle(b' 123 101\n'))
        self.assertFalse(self.idle(b' 123 101\n 124 123\n 125 124\n'))

    def test_invalid_or_incomplete_tree_is_never_idle(self):
        for code, output in ((1, b'123 101\n'), (0, b'123 101\n-1 0\n'), (0, b'123 101\n124\n'),
                             (0, b'124 123\n'), (0, b'123 101\n123 101\n')):
            with self.subTest(code=code, output=output), self.assertRaises(DesktopInputUnavailable):
                self.idle(output, code=code)

    def test_other_systems_keep_the_full_process_query(self):
        for system in ('Linux', 'FreeBSD', 'OpenBSD', 'NetBSD'):
            with self.subTest(system=system):
                self.assertTrue(self.idle(b'123 101\n200 100\n', system=system))
                self.assertFalse(self.idle(b'123 101\n200 123\n', system=system))
