import unittest

from lurker_lab.suites.packages.arch_database import inspect_database


class ArchRegistrationControls(unittest.TestCase):
    def setUp(self):
        self.candidate = {'version': '0.1.0', 'architecture': 'x86_64', 'files': {'usr/lib/lurker/bin/lurker': {}}}
        self.audit = {'metadata': {'dependencies': ['glibc>=2.39', 'sudo']}, 'directories': ['usr', 'usr/lib', 'usr/lib/lurker', 'usr/lib/lurker/bin']}
        self.description = (b'%NAME%\nlurker\n\n%BASE%\nlurker\n\n%VERSION%\n0.1.0-1\n\n%ARCH%\nx86_64\n\n'
                            b'%LICENSE%\nGPL-3.0-only\n\n%XDATA%\npkgtype=pkg\n\n%DEPENDS%\nglibc>=2.39\nsudo\n')
        self.files = b'%FILES%\nusr/\nusr/lib/\nusr/lib/lurker/\nusr/lib/lurker/bin/\nusr/lib/lurker/bin/lurker\n'

    def test_native_registration_matches_the_exact_archive_removal_scope(self):
        self.assertEqual(inspect_database(self.description, self.files, self.candidate, self.audit),
                         {'valid': True, 'files': 1, 'directories': 4, 'backup_files': 0})

    def test_changed_registration_extra_paths_backup_actions_and_duplicates_are_rejected(self):
        variants = [(self.description.replace(b'0.1.0-1', b'0.2.0-1'), self.files),
                    (self.description.replace(b'glibc>=2.39', b'glibc>=2.38'), self.files),
                    (self.description, self.files + b'etc/unrelated\n'),
                    (self.description, self.files + b'%BACKUP%\nusr/lib/lurker/bin/lurker\tchecksum\n'),
                    (self.description, self.files + b'%FILES%\nusr/lib/lurker/bin/lurker\n'),
                    (self.description, self.files + b'usr/lib/lurker/bin/lurker\n')]
        for description, files in variants:
            with self.subTest(description=description[-60:], files=files[-60:]), self.assertRaises(ValueError):
                inspect_database(description, files, self.candidate, self.audit)
