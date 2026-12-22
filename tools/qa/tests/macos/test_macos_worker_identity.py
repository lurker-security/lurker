import ctypes
import errno
import os
from pathlib import Path
import signal
import sys
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos import macos_worker_identity as identity


class MacWorkerIdentityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path('/private/var/folders/test/C/lurker-run/folders')
        self.binary = '/Applications/Lurker.app/Contents/MacOS/lurker'
        self.binding = {'name': 'session-45-89', 'worker': {'pid': 101, 'birth': '20:10'},
                        'monitor': {'pid': 99, 'birth': '19:5'}, 'source': '/private/case/vault',
                        'mountpoint': '/private/case/mount'}
        self.native = Mock()
        self.native.child.return_value = 101
        self.native.token.side_effect = {99: b'monitor', 101: b'child'}.__getitem__
        self.paths = self.enterContext(patch.object(identity, 'installed_paths'))

    def commands(self, backend):
        self.binding['backend'] = backend
        helper = '/app/' + ('lurker-cryptomator' if backend == 'cryptomator' else backend)
        worker = '/app/runtime/bin/java' if backend == 'cryptomator' else helper
        self.paths.return_value = (helper, worker)
        monitor = [self.binary, '--lurker-folder-supervisor', str(self.root / self.binding['name']), helper, 'mount']
        child = [worker]
        if backend == 'cryptomator':
            monitor.append('9')
            child.extend(['--enable-native-access=org.cryptomator.jfuse.linux.amd64,org.cryptomator.jfuse.linux.aarch64,org.cryptomator.jfuse.mac',
                          '-Xmx256m', '-Xss5m', '-Dfile.encoding=UTF-8', '--module-path', '/app/mods', '--add-modules',
                          'ALL-MODULE-PATH', '-m', 'org.lurker.cryptomator/org.lurker.cryptomator.Main', 'mount'])
        elif backend == 'cryfs':
            child.extend(['--foreground', '-o', 'backend=fskit'])
        else:
            child.extend(['-fg', '-q', '-passfile', '/dev/stdin'])
        child.extend([self.binding['source'], self.binding['mountpoint']])
        if backend == 'cryptomator':
            child.append('--fenced-mountpoint')
        self.native.observe.side_effect = [(b'monitor', 1, monitor), (b'child', 99, child)]
        return monitor, child

    def observe(self):
        return identity.worker_tokens(self.native, self.binding, {'path': self.binary}, self.root)

    def test_only_the_native_child_of_the_bound_supervisor_is_eligible(self):
        for backend in ('cryptomator', 'cryfs', 'gocryptfs'):
            self.commands(backend)
            self.assertEqual(self.observe(), (b'monitor', b'child'))
            self.native.child.assert_called_with(99)
            self.native.observe.assert_called_with(101, self.binding['worker'], self.paths.return_value[1])

    def test_reject_changed_monitor_child_and_mount_arguments_before_signal(self):
        for command, position in ((0, 2), (0, 3), (0, 5), (1, 0), (1, 3), (1, 6), (1, -1), (1, -2), (1, -3)):
            with self.subTest(command=command, position=position), self.assertRaises(ValueError):
                self.commands('cryptomator')[command][position] = '/other'
                self.observe()
        self.commands('cryfs')
        self.binding['worker']['pid'] = 102
        with self.assertRaises(ValueError):
            self.observe()
        self.commands('cryfs')
        self.binding['worker']['pid'] = 101
        self.native.token.side_effect = [b'monitor', b'reused']
        with self.assertRaises(ValueError):
            self.observe()
        self.native.interrupt.assert_not_called()

    def test_cryptomator_requires_the_fence_option_after_the_mountpoint(self):
        self.commands('cryptomator')[1].pop()
        with self.assertRaisesRegex(ValueError, 'does not own'):
            self.observe()
        self.native.interrupt.assert_not_called()

    def test_unexpected_worker_options_block_the_fault(self):
        for backend in ('cryptomator', 'gocryptfs', 'cryfs'):
            with self.subTest(backend=backend), self.assertRaises(ValueError):
                self.commands(backend)[1].insert(1, '--unplanned')
                self.observe()
        self.native.interrupt.assert_not_called()

    def test_reject_unverified_task_or_ambiguous_children(self):
        native = object.__new__(identity.DarwinProcesses)
        native.proc = Mock()
        native.proc.proc_listchildpids.return_value = 2
        with self.assertRaises(ValueError):
            native.child(99)
        native.uid = 501
        native.info = Mock(return_value=Mock(status=2, uid=501, ruid=501, svuid=501, seconds=20, microseconds=11))
        native.token = Mock(return_value=bytes(32))
        with self.assertRaises(ValueError):
            native.observe(101, self.binding['worker'], '/app/cryfs')
        native.proc.proc_pidpath_audittoken.assert_not_called()

    def test_signal_uses_only_the_original_audit_token_and_propagates_refusal(self):
        native = object.__new__(identity.DarwinProcesses)
        native.proc = Mock()
        native.proc.proc_signal_with_audittoken.return_value = errno.ESRCH
        with patch.object(os, 'kill') as kill, self.assertRaises(ProcessLookupError):
            native.interrupt(bytes(range(32)))
        kill.assert_not_called()
        token, sig = native.proc.proc_signal_with_audittoken.call_args.args
        self.assertEqual((ctypes.sizeof(token), bytes(token), sig), (32, bytes(range(32)), signal.SIGKILL))

    def test_native_arguments_ignore_environment_and_reject_incomplete_packets(self):
        count = (2).to_bytes(4, sys.byteorder)
        packet = count + b'/app/cli\0\0/app/cli\0mount\0PATH=private\0'
        self.assertEqual(identity.arguments(packet), ['/app/cli', 'mount'])
        for invalid in (b'', count + b'/app/cli\0\0/app/cli\0mount', count + b'\0/app/cli\0mount\0'):
            with self.assertRaises(ValueError):
                identity.arguments(invalid)


class InstalledPrograms(unittest.TestCase):
    def test_cryptomator_requires_both_launchers_and_the_private_runtime(self):
        root = '/Applications/Lurker.app/'
        script = 'Contents/Resources/backends/cryptomator/lurker-cryptomator'
        files = {name: {'mode': 0o755, 'sha256': 'original'} for name in (
            'Contents/MacOS/lurker', 'Contents/Helpers/lurker-cryptomator',
            'Contents/Resources/backends/cryptomator/runtime/bin/java', script)}
        installed = {'layout': 'macos', 'path': root + 'Contents/MacOS/lurker', 'files': files}
        with (patch.object(identity, 'trusted_path', side_effect=lambda path: path),
              patch.object(identity, 'sha256_file', return_value='original')):
            self.assertEqual(identity.installed_paths(installed, 'cryptomator'),
                             (root + 'Contents/Helpers/lurker-cryptomator',
                              root + 'Contents/Resources/backends/cryptomator/runtime/bin/java'))
            files[script]['sha256'] = 'changed'
            with self.assertRaises(ValueError):
                identity.installed_paths(installed, 'cryptomator')


if __name__ == '__main__':
    unittest.main()
