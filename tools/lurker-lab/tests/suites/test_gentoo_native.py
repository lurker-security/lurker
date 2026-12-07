from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.gentoo_native import portage_command, repository_configuration


class GentooNativeCommandControls(unittest.TestCase):
    def test_repository_override_cannot_point_at_a_login_user_checkout(self):
        for name in ('/home/user/repository', '/usr/local/share/lurker-lab/gentoo-candidates/not-a-transaction',
                     '/usr/local/share/lurker-lab/gentoo-candidates/' + 'a'*32 + '/../../escape'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                repository_configuration(name)

    def test_native_entry_uses_isolated_os_python_and_an_explicit_clean_environment(self):
        root = Path('/var/db/lurker-lab/gentoo-transactions') / ('a'*32)
        reference = Path('/usr/local/share/lurker-lab/gentoo-candidates') / ('a'*32)
        with patch('lurker_lab.suites.gentoo_native.root_path'), \
             patch('lurker_lab.suites.gentoo_native.check_distdir', return_value=Path('/var/cache/lurker-lab/gentoo-distfiles')/('a'*32)), \
             patch('lurker_lab.suites.gentoo_native.administrator_python', return_value='/usr/bin/python3.14'), \
             patch('lurker_lab.suites.gentoo_native.platform.machine', return_value='x86_64'):
            argv = portage_command(root, reference, 'emerge', ['--ignore-default-opts', '--pretend'])
        self.assertEqual(argv[:2], ['/usr/bin/env', '-i'])
        position = argv.index('/usr/bin/python3.14')
        environment = dict(value.split('=', 1) for value in argv[2:position])
        self.assertFalse({'PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV', 'CARGO_HOME'} & set(environment))
        self.assertEqual(environment['PORTAGE_CONFIGROOT'], '/')
        self.assertEqual(environment['DISTDIR'], '/var/cache/lurker-lab/gentoo-distfiles/' + 'a'*32 + '/distfiles')
        self.assertEqual(environment['PORTAGE_TMPDIR'], '/var/cache/lurker-lab/gentoo-distfiles/' + 'a'*32 + '/tmp')
        self.assertIn('location = ' + str(reference/'repository'), environment['PORTAGE_REPOSITORIES'])
        self.assertEqual(argv[position:position+4], ['/usr/bin/python3.14', '-I', '-B', '/usr/lib/python-exec/python3.14/emerge'])
        self.assertEqual(argv[-2:], ['--ignore-default-opts', '--pretend'])

    def test_unknown_tools_or_nul_arguments_cannot_enter_the_fixed_native_command(self):
        with patch('lurker_lab.suites.gentoo_native.root_path'):
            for tool, args in (('python', []), ('emerge', ['unsafe\0argument']), ('emerge', 'not-an-argv')):
                with self.subTest(tool=tool), self.assertRaises(ValueError):
                    portage_command(Path('/var/db/lurker-lab'), None, tool, args)
