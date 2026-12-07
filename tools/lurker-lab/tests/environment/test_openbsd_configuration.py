import unittest

from lurker_lab.environment.openbsd_configuration import memory_configuration


class OpenbsdConfigurationControls(unittest.TestCase):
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
