import inspect
import json
import os
from pathlib import Path
import platform
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.portage_use import CONTENT, PREVIOUS, PROGRAM, configure, prepare
from lurker_lab.environment.profiles import load_profile


class PortageUseTransportTests(unittest.TestCase):
    def test_virtual_display_dependencies_do_not_require_login_changes(self):
        profile = load_profile('gentoo')
        self.assertIn('gui-wm/sway', profile['packages'])
        self.assertIn('dev-build/meson', profile['packages'])
        self.assertIn(b'x11-base/xorg-server xvfb -elogind', CONTENT.splitlines())
        self.assertIn(b'media-libs/freetype harfbuzz', CONTENT.splitlines())
        self.assertIn(b'media-libs/mesa X wayland vulkan', CONTENT.splitlines())
        self.assertNotIn(b'pambase', CONTENT)

    def test_selected_sdk_is_never_elevated_and_reexec_keeps_the_original_change(self):
        identity = SimpleNamespace(sudo='/usr/bin/sudo')
        owner = {'operation': 'fixture'}
        observed = {'ready': True, 'changed': True, 'before_sha256': None}
        with tempfile.TemporaryDirectory() as directory, \
                patch('lurker_lab.environment.portage_use.trusted_path') as trusted, \
                patch('lurker_lab.environment.portage_use.command', return_value=SimpleNamespace(stdout=json.dumps(observed))) as command:
            for _ in range(2):
                changes, state = prepare(identity, directory, apply=True, owner=owner)
                self.assertEqual(state, observed)
                self.assertEqual(len(changes), 1)
            argv = command.call_args.args[0]
            self.assertEqual(argv[:7], ['/usr/bin/sudo', '-n', '/usr/bin/python3', '-I', '-S', '-B', '-c'])
            self.assertEqual(argv[7:], [PROGRAM, 'apply', json.dumps(owner, sort_keys=True)])
            trusted.assert_called_with('/usr/bin/python3')


@unittest.skipUnless(platform.system() == 'Linux' and os.geteuid() == 0,
                     'native administrator control uses an inert root-owned configuration tree')
class PortageUseNativeControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='.lurker-portage-control-', dir='/root')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.owner = {'schema': 1, 'token': 'a'*32, 'operation': 'fixture-1', 'machine': 'fixture-machine',
                      'boot': 'fixture-boot', 'uid': 1401, 'host_id': 'gentoo'}
        active = self.root/'var/db/lurker-lab/active'
        active.mkdir(parents=True, mode=0o700)
        (active/'owner.json').write_text(json.dumps(self.owner))
        (active/'token').write_text(self.owner['token'])
        (self.root/'boot-id').write_text(self.owner['boot'])
        (self.root/'etc/portage/package.use').mkdir(parents=True)
        code = inspect.getsource(configure).replace('/var/db/lurker-lab', str(self.root/'var/db/lurker-lab'))
        code = code.replace('/etc/portage', str(self.root/'etc/portage'))
        code = code.replace('/proc/sys/kernel/random/boot_id', str(self.root/'boot-id'))
        namespace = {'CONTENT': CONTENT, 'PREVIOUS': PREVIOUS}
        exec(compile(code, '<native-portage-use-control>', 'exec'), namespace)
        self.configure = namespace['configure']
        self.directory = self.root/'etc/portage/package.use'
        self.target = self.directory/'zz-lurker-lab'

    def test_inspection_creation_repeat_and_original_change_checkpoint(self):
        unrelated = self.directory/'original'
        unrelated.write_bytes(b'media-libs/mesa -vulkan\n')
        self.assertFalse(self.configure('inspect', self.owner)['ready'])
        self.assertFalse(self.target.exists())
        first = self.configure('apply', self.owner)
        self.assertTrue(first['changed'])
        self.assertTrue(first['ready'])
        self.assertEqual(self.configure('apply', self.owner), first)
        other = self.owner | {'operation': 'fixture-2'}
        (self.root/'var/db/lurker-lab/active/owner.json').write_text(json.dumps(other))
        self.assertFalse(self.configure('apply', other)['changed'])
        self.assertEqual(self.target.read_bytes(), CONTENT)
        self.assertEqual(unrelated.read_bytes(), b'media-libs/mesa -vulkan\n')

    def test_conflicting_file_symlink_hardlink_and_writable_parent_are_preserved(self):
        self.target.write_bytes(b'operator configuration\n')
        with self.assertRaisesRegex(ValueError, 'preserve the conflicting'):
            self.configure('apply', self.owner)
        self.assertEqual(self.target.read_bytes(), b'operator configuration\n')
        self.target.unlink()
        original = self.directory/'original'
        original.write_bytes(CONTENT)
        self.target.symlink_to(original)
        with self.assertRaises(ValueError):
            self.configure('apply', self.owner)
        self.target.unlink()
        os.link(original, self.target)
        with self.assertRaises(ValueError):
            self.configure('apply', self.owner)
        self.target.unlink()
        self.directory.chmod(0o777)
        with self.assertRaises(ValueError):
            self.configure('apply', self.owner)
        self.assertEqual(original.read_bytes(), CONTENT)

    def test_only_exact_previous_managed_file_can_be_upgraded(self):
        edited = PREVIOUS + b'# operator selection\n'
        self.target.write_bytes(edited)
        with self.assertRaisesRegex(ValueError, 'preserve the conflicting'):
            self.configure('apply', self.owner)
        self.assertEqual(self.target.read_bytes(), edited)
        self.target.write_bytes(PREVIOUS)
        self.assertFalse(self.configure('inspect', self.owner)['ready'])
        self.assertEqual(self.target.read_bytes(), PREVIOUS)
        first = self.configure('apply', self.owner)
        self.assertTrue(first['changed'])
        self.assertTrue(first['ready'])
        self.assertEqual(self.configure('apply', self.owner), first)
        self.assertEqual(self.target.read_bytes(), CONTENT)

    def test_wrong_lock_and_boot_cannot_publish_a_configuration(self):
        with self.assertRaisesRegex(ValueError, 'current machine lock'):
            self.configure('apply', self.owner | {'token': 'b'*32})
        (self.root/'boot-id').write_text('other-boot')
        with self.assertRaisesRegex(ValueError, 'current machine lock'):
            self.configure('apply', self.owner)
        self.assertFalse(self.target.exists())
