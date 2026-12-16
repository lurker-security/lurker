from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.macos import macos_window_lifecycle as desktop


class MacWindowLifecycleTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.root = Path(directory)
        self.binary = self.root / 'lurker-desktop'
        self.binary.write_text('inert installed app')
        self.request = {'uid': 501, 'binary': str(self.binary), 'sha256': sha256_file(self.binary)}
        self.server = Mock()
        self.server.readiness.return_value = None
        self.server.executable.return_value = str(self.binary)
        self.server.visible.return_value = {'pid': 123, 'window': 42, 'width': 500, 'height': 600}
        self.server.normal_close.return_value = True
        self.server.focused.return_value = True
        self.child = Mock()
        self.child.pid = 123
        self.child.returncode = None
        self.child.poll.side_effect = lambda: self.child.returncode

        def wait(timeout):
            self.child.returncode = 0
            return 0

        self.child.wait.side_effect = wait
        self.launch = self.enterContext(patch.object(desktop, 'subprocess', SimpleNamespace(
            Popen=Mock(return_value=self.child), DEVNULL=-3, STDOUT=-2, TimeoutExpired=desktop.subprocess.TimeoutExpired))).Popen
        self.enterContext(patch.object(desktop, 'os', SimpleNamespace(getuid=lambda: 501, geteuid=lambda: 501,
                                                                     environ={'HOME': str(self.root)})))
        self.enterContext(patch.object(desktop, 'process_identity', return_value='observed-start'))
        self.enterContext(patch.object(desktop, 'trusted_path', side_effect=Path))
        self.enterContext(patch.object(desktop.time, 'sleep'))

    def test_approval_blocks_before_application_launch(self):
        self.server.readiness.return_value = 'accessibility-approval-unavailable'
        result = desktop.run_desktop(self.request, self.root, self.server)
        self.assertEqual((result['status'], result['cleanup']), ('blocked', 'clean'))
        self.assertEqual(result['reason'], 'accessibility-approval-unavailable')
        self.launch.assert_not_called()

    def test_original_window_closes_and_original_process_exits(self):
        result = desktop.run_desktop(self.request, self.root, self.server)
        self.assertEqual((result['status'], result['cleanup']), ('passed', 'clean'))
        self.assertEqual(result['observations']['desktop_exit'], 0)
        self.assertTrue(result['observations']['focused_window'])
        self.assertEqual(self.launch.call_args.kwargs['env']['SLINT_BACKEND'], 'winit-software')
        self.server.normal_close.assert_called_once_with(self.server.visible.return_value, str(self.binary))
        self.child.wait.assert_called_once_with(timeout=15)

    def test_private_workflow_gets_only_the_original_window_and_discards_output(self):
        workflow = Mock(return_value=False)
        result = desktop.run_desktop(self.request, self.root, self.server, workflow=workflow, environment={'HOME': 'private'})
        workflow.assert_called_once_with(self.child, self.server.visible.return_value)
        self.assertEqual(self.launch.call_args.kwargs['env'], {'HOME': 'private', 'SLINT_BACKEND': 'winit-software'})
        self.assertEqual(self.launch.call_args.kwargs['stdout'], desktop.subprocess.DEVNULL)
        self.assertFalse((self.root / 'desktop.log').exists())
        self.assertEqual((result['status'], result['cleanup']), ('failed', 'clean'))

    def test_private_workflow_requires_isolation_and_closes_even_after_failure(self):
        workflow = Mock(side_effect=ValueError('original failure'))
        with self.assertRaises(ValueError):
            desktop.run_desktop(self.request, self.root, self.server, workflow=workflow)
        with self.assertRaises(ValueError):
            desktop.run_desktop(self.request | {'capture': {}}, self.root, self.server, workflow=workflow, environment={})
        self.launch.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'original failure'):
            desktop.run_desktop(self.request, self.root, self.server, workflow=workflow, environment={'HOME': 'private'})
        self.server.normal_close.assert_called_once()
        self.child.wait.assert_called_once()

    def test_close_failure_retains_child_without_signals(self):
        self.server.normal_close.return_value = False
        result = desktop.run_desktop(self.request, self.root, self.server)
        self.assertEqual((result['status'], result['cleanup']), ('failed', 'retained'))
        self.assertEqual(result['retained'][0]['pid'], self.child.pid)
        self.child.terminate.assert_not_called()
        self.child.kill.assert_not_called()

    def test_replaced_window_is_not_closed(self):
        first = self.server.visible.return_value
        replacement = first | {'window': 43}
        self.server.visible.side_effect = [first, replacement, replacement]
        result = desktop.run_desktop(self.request, self.root, self.server)
        self.assertEqual((result['status'], result['cleanup']), ('failed', 'retained'))
        self.assertEqual(result['reason'], 'desktop-window-changed')
        self.server.normal_close.assert_not_called()

    def test_changed_app_is_rejected_before_prerequisites_or_launch(self):
        self.binary.write_text('different bytes')
        with self.assertRaisesRegex(ValueError, 'admitted package binary'):
            desktop.run_desktop(self.request, self.root, self.server)
        self.server.readiness.assert_not_called()
        self.launch.assert_not_called()

    def test_lost_focus_withholds_input_and_still_closes_the_owned_window(self):
        self.server.focused.return_value = False
        workflow = Mock()
        result = desktop.run_desktop(self.request, self.root, self.server, workflow=workflow, environment={'HOME': 'private'})
        self.assertEqual((result['status'], result['reason']), ('failed', 'desktop-window-not-focused'))
        workflow.assert_not_called()
        self.server.normal_close.assert_called_once()
        self.child.wait.assert_called_once()
