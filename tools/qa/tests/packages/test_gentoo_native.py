from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.packages.gentoo_native import gentoo_repository, portage_command, repository_configuration


class GentooNativeCommandControls(unittest.TestCase):
    def test_repository_override_cannot_point_at_a_login_user_checkout(self):
        for name in ('/home/user/repository', '/srv/build/lurker/protected/gentoo-candidates/not-a-transaction',
                     '/srv/build/lurker/protected/gentoo-candidates/' + 'a'*32 + '/../../escape'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                repository_configuration(name, '/var/db/repos/gentoo')

    def test_native_entry_uses_isolated_os_python_and_an_explicit_clean_environment(self):
        root = Path('/srv/build/lurker/protected/lab/gentoo-transactions') / ('a'*32)
        reference = Path('/srv/build/lurker/protected/gentoo-candidates') / ('a'*32)
        master = '/srv/Portage trees/gentoo'
        with patch('lurker_lab.suites.packages.gentoo_native.root_path'), \
             patch('lurker_lab.suites.packages.gentoo_native.check_distdir', return_value=Path('/srv/build/lurker/protected/gentoo-distfiles')/('a'*32)), \
             patch('lurker_lab.suites.packages.gentoo_native.administrator_python', return_value='/usr/bin/python3.14'), \
             patch('lurker_lab.suites.packages.gentoo_native.platform.machine', return_value='x86_64'), \
             patch('lurker_lab.suites.packages.gentoo_native.gentoo_repository', return_value=master) as validate:
            argv = portage_command(root, reference, 'emerge', ['--ignore-default-opts', '--pretend'], master=master)
        validate.assert_called_once_with(master)
        self.assertEqual(argv[:2], ['/usr/bin/env', '-i'])
        position = argv.index('/usr/bin/python3.14')
        environment = dict(value.split('=', 1) for value in argv[2:position])
        self.assertFalse({'PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV', 'CARGO_HOME'} & set(environment))
        self.assertEqual(environment['PORTAGE_CONFIGROOT'], '/')
        self.assertEqual(environment['DISTDIR'], '/srv/build/lurker/protected/gentoo-distfiles/' + 'a'*32 + '/distfiles')
        self.assertEqual(environment['PORTAGE_TMPDIR'], '/srv/build/lurker/protected/gentoo-distfiles/' + 'a'*32 + '/tmp')
        self.assertIn('[gentoo]\nlocation = ' + master + '\n', environment['PORTAGE_REPOSITORIES'])
        self.assertIn('location = ' + str(reference/'repository'), environment['PORTAGE_REPOSITORIES'])
        self.assertEqual(argv[position:position+4], ['/usr/bin/python3.14', '-I', '-B', '/usr/lib/python-exec/python3.14/emerge'])
        self.assertEqual(argv[-2:], ['--ignore-default-opts', '--pretend'])

    def test_discovery_command_uses_the_host_configuration(self):
        with patch('lurker_lab.suites.packages.gentoo_native.root_path'), \
             patch('lurker_lab.suites.packages.gentoo_native.administrator_python', return_value='/usr/bin/python3.14'):
            argv = portage_command(Path('/srv/build/lurker/protected/lab'), None, 'portageq',
                                   ['get_repo_path', '/', 'gentoo'])
        self.assertNotIn('PORTAGE_REPOSITORIES', '\n'.join(argv))
        self.assertEqual(argv[-3:], ['get_repo_path', '/', 'gentoo'])

    def test_repository_path_cannot_inject_settings(self):
        for value in ('relative', '/repos/gentoo\n[other]', '/repos/%(location)s', '/repos/gentoo\x00'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                gentoo_repository(value)

    def test_unknown_tools_or_nul_arguments_cannot_enter_the_fixed_native_command(self):
        with patch('lurker_lab.suites.packages.gentoo_native.root_path'):
            for tool, args in (('python', []), ('emerge', ['unsafe\0argument']), ('emerge', 'not-an-argv')):
                with self.subTest(tool=tool), self.assertRaises(ValueError):
                    portage_command(Path('/srv/build/lurker/protected/lab'), None, tool, args)
