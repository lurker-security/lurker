from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

from lurker_lab.common.openbsd_configuration import memory_configuration, native_python
from lurker_lab.common.openbsd_guard import administrator_python


class OpenbsdConfigurationControls(unittest.TestCase):
    def test_native_python_rechecks_the_package_alias_and_its_protected_target(self):
        with tempfile.TemporaryDirectory() as root, patch('lurker_lab.common.openbsd_configuration.protected_path') as check:
            bin_dir = Path(root).resolve()
            alias = bin_dir / 'python3'
            installed = bin_dir / 'python3.99'
            installed.touch(mode=0o755)
            alias.symlink_to(installed)
            check.side_effect = [bin_dir, installed]
            self.assertEqual(native_python(), str(installed))
            self.assertEqual(check.call_args_list, [call('/usr/local/bin', True), call(installed)])
            check.side_effect = [bin_dir, installed]
            self.assertEqual(administrator_python(), str(installed))
            installed.chmod(0o600)
            check.side_effect = [bin_dir, installed]
            with self.assertRaisesRegex(ValueError, 'administrator Python'):
                administrator_python()
            alias.unlink()
            alias.symlink_to('/bin/sh')
            check.side_effect = [bin_dir]
            with self.assertRaisesRegex(ValueError, 'unexpected OpenBSD Python alias'):
                native_python()

    def test_preserves_existing_settings_comments_and_missing_final_newline(self):
        original = b'# native settings\nnet.inet.ip.forwarding=1\nkern.allowkmem=0'
        value, updated = memory_configuration(original)
        self.assertEqual(value, '0')
        self.assertTrue(updated.startswith(original+b'\n'))
        self.assertTrue(updated.endswith(b'kern.allowkmem=1\n'))
        self.assertEqual(memory_configuration(updated), ('1', updated))

    def test_uses_last_active_assignment_and_preserves_a_ready_file_exactly(self):
        ready = b'# kern.allowkmem=0\nkern.allowkmem = 0\n kern.allowkmem = 1 # native\n'
        self.assertEqual(memory_configuration(ready), ('1', ready))
        self.assertEqual(memory_configuration(b'')[0], None)
        self.assertEqual(memory_configuration(ready+b'kern.allowkmem=0\n')[0], '0')

    def test_refuses_unknown_values_binary_content_and_oversized_updates(self):
        for data in (b'kern.allowkmem=yes\n', b'kern.allowkmem\n', b'kern.allowkmem=1=0\n',
                     b'\0', b'\xff', b'#'+b'x'*1024**2, b'#'+b'x'*(1024**2-1), 'text'):
            with self.subTest(data=repr(data)[:80]), self.assertRaises(ValueError):
                memory_configuration(data)
