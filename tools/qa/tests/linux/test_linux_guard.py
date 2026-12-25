from pathlib import Path
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_guard import administrator_python, confirmed_linux_handoff, root_directory, root_path


@unittest.skipUnless(sys.platform == 'linux', 'native Linux OS Python paths are required')
class LinuxAdministratorPaths(unittest.TestCase):
    def test_inherited_group_is_limited_to_shared_paths_and_private_lock(self):
        lock = Path('/srv/build/lurker/protected/lab/active')
        token = lock / 'token'
        mode = 0o600

        def attributes(path):
            bits = stat.S_IFREG | mode if path == token else stat.S_IFDIR | (0o700 if path == lock else 0o755)
            return os.stat_result((bits, 1, 1, 1, 0, 123 if path != Path('/') else 0, 0, 0, 0, 0))

        with (patch.object(Path, 'resolve', lambda path, **kw: path),
              patch.object(Path, 'lstat', attributes), patch.object(Path, 'stat', attributes)):
            self.assertEqual(root_path(token), token)
            for directory in (lock.parent / 'transaction', Path('/usr/bin')):
                with self.assertRaises(ValueError):
                    root_path(directory, True)
            mode = 0o644
            with self.assertRaisesRegex(ValueError, 'private'):
                root_path(token)

    def test_openrc_without_machine_id_must_match_frozen_public_host_identity(self):
        from hashlib import sha256
        from lurker_lab.suites.linux.linux_guard import guard_owner
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        machine = sha256(b'ssh-key:ssh-ed25519 abc').hexdigest()
        owner = dict(schema=1, token='1' * 32, operation='mock', machine=machine, boot=boot, uid=1000, host_id='gentoo')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'owner.json').write_text(json.dumps(owner))
            (root/'token').write_text(owner['token'])
            (root/'os-release').write_text('ID=gentoo')
            public = root/'ssh_host_ed25519_key.pub'
            public.write_text('ssh-ed25519 abc host-comment')
            def fixture(value, directory=False):
                return root if directory else root/Path(value).name
            with (patch('os.geteuid', return_value=0), patch('os.path.lexists', return_value=False),
                  patch('pwd.getpwuid'), patch('lurker_lab.suites.linux.linux_guard.root_path', side_effect=fixture)):
                self.assertEqual(guard_owner(owner), owner)
                public.write_text('ssh-ed25519 changed host-comment')
                with self.assertRaisesRegex(ValueError, 'identity changed'):
                    guard_owner(owner)

    def test_handoff_requires_original_owner_new_boot_and_current_kernel(self):
        owner = {'boot': 'a1111111-b111-c111-d111-e11111111111', 'token': '1' * 32}
        boot = 'a2222222-b222-c222-d222-e22222222222'
        with tempfile.TemporaryDirectory() as directory:
            active = Path(directory)
            marker = active / 'reboot-handoff'
            marker.mkdir()
            records = {'from': owner['boot'], 'owner.json': json.dumps(owner), 'boot': boot, 'release': os.uname().release}
            for name, value in records.items():
                (marker / name).write_text(value)
            with patch('lurker_lab.suites.linux.linux_guard.root_path', side_effect=lambda path: path):
                self.assertTrue(confirmed_linux_handoff(active, owner, boot))
                for name, invalid in (('from', boot), ('release', 'old-kernel'), ('boot', owner['boot']), ('owner.json', '{}')):
                    with self.subTest(record=name):
                        path = marker / name
                        path.write_text(invalid)
                        self.assertFalse(confirmed_linux_handoff(active, owner, boot))
                        path.write_text(records[name])
                (marker / 'boot').unlink()
                self.assertFalse(confirmed_linux_handoff(active, owner, boot))

    def test_only_the_resolved_root_protected_os_python_is_selected(self):
        selected = Path(administrator_python())
        self.assertEqual(selected, selected.resolve(strict=True))
        self.assertEqual(selected.parent, Path('/usr/bin'))
        self.assertEqual(selected.stat().st_uid, 0)
        self.assertFalse(selected.stat().st_mode & 0o022)

    def test_selected_interpreter_accepts_the_isolated_standard_library_protocol(self):
        selected = administrator_python()
        code = 'import json,sys;print(json.dumps({"executable":sys.executable,"version":list(sys.version_info[:2])}))'
        result = subprocess.run([selected, '-I', '-S', '-B', '-c', code], capture_output=True, timeout=10, check=True)
        actual = json.loads(result.stdout)
        self.assertEqual(actual['executable'], selected)
        self.assertGreaterEqual(actual['version'], [3, 11])
        self.assertEqual(result.stderr, b'')

    def test_user_files_links_and_writable_ancestors_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root/'program'
            file.write_text('inert untrusted tool')
            file.chmod(0o755)
            link = root/'alias'
            link.symlink_to('/usr/bin/python3')
            for value in (file, link, Path('/usr/bin/../bin/python3')):
                with self.subTest(path=str(value)), self.assertRaises(ValueError):
                    root_path(value, single=False)

    def test_root_owned_system_executables_can_explicitly_allow_hard_links(self):
        system_file = Path('/usr/bin/env').resolve(strict=True)
        real_stat = Path.stat

        def native_stat(path, *args, **kwargs):
            observed = real_stat(path, *args, **kwargs)
            if path == system_file:
                fields = list(observed)
                fields[3] = 4
                return os.stat_result(fields)
            return observed

        with patch.object(Path, 'stat', native_stat):
            with self.assertRaisesRegex(ValueError, 'multiple links'):
                root_path(system_file)
            self.assertEqual(root_path(system_file, single=False), system_file)

    def test_creation_refuses_an_unprotected_parent_before_creating_a_child(self):
        with tempfile.TemporaryDirectory() as directory:
            child = Path(directory)/'uncreated'
            with self.assertRaises(ValueError):
                root_directory(child)
            self.assertFalse(child.exists())
