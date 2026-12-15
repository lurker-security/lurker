from copy import deepcopy
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd.netbsd_context import NATIVE_TOOLS, verify_context


class NetbsdContextControls(unittest.TestCase):
    def setUp(self):
        self.sha = hashlib.sha256(b'inert native tool').hexdigest()
        self.native = {'schema': 1, 'system': 'NetBSD', 'release': '11.1', 'architecture': 'x86_64', 'pkgtools_version': '20260227',
                       'database': '/usr/pkg/pkgdb', 'refcount_database': '/usr/pkg/pkgdb.refcount', 'dependencies': ['sudo-1.9.17p1'],
                       'native_tools': {name: self.sha for name in NATIVE_TOOLS},
                       'paths': {'/usr/pkg/bin/sudo': {'path': '/usr/pkg/bin/sudo', 'sha256': self.sha,
                                                     'owner': 'sudo-1.9.17p1', 'privileged_hash': True}}}
        self.commands = []

    def query(self, argv):
        self.commands.append(argv)
        value = {'PKG_DBDIR': '/usr/pkg/pkgdb', 'PKG_REFCOUNT_DBDIR': '/usr/pkg/pkgdb.refcount',
                 '-p': 'x86_64', '-V': '20260227'}.get(argv[-1], 'sudo-1.9.17p1')
        return {'exit': 0, 'stdout': value+'\n', 'stderr': ''}

    def verify(self, native=None, query=None):
        with patch('platform.system', return_value='NetBSD'), patch('platform.release', return_value='11.1'), \
                patch('lurker_lab.suites.netbsd.netbsd_context.root_path', side_effect=lambda value, directory=False, single=False: Path(value)), \
                patch('lurker_lab.suites.netbsd.netbsd_context.sha256_file', return_value=self.sha), \
                patch.object(Path, 'resolve', autospec=True, side_effect=lambda path, strict=False: path):
            return verify_context(self.native if native is None else native, query or self.query)

    def test_complete_context_is_rechecked_with_only_fixed_native_commands(self):
        actual = self.verify()
        self.assertTrue(actual['valid'])
        self.assertEqual(actual['dependencies'], self.native['dependencies'])
        self.assertEqual(len(self.commands), 6)
        self.assertIn(['/usr/sbin/pkg_info', '-V'], self.commands)
        self.assertTrue(all(command[0] in {'/usr/sbin/pkg_admin', '/usr/sbin/pkg_info', '/usr/bin/uname'}
                            for command in self.commands))

    def test_package_qa_requires_no_builder_but_checks_the_pkgtools_version(self):
        self.assertNotIn('/usr/sbin/pkg_create', self.native['native_tools'])
        with self.assertRaisesRegex(ValueError, 'pkgtools context'):
            self.verify(self.native | {'pkgtools_version': '20260101'})

    def test_legacy_builder_digest_is_still_verified_and_other_tools_are_refused(self):
        tools = self.native['native_tools']
        tools['/usr/sbin/pkg_create'] = self.sha
        self.assertTrue(self.verify()['valid'])
        tools['/usr/sbin/pkg_create'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'tool bytes'):
            self.verify()
        tools['/usr/sbin/other'] = self.sha
        with self.assertRaisesRegex(ValueError, 'complete tools'):
            self.verify()

    def test_missing_tools_dependency_paths_or_sudo_boundary_cannot_pass(self):
        for key, value in [('native_tools', {}), ('paths', {}), ('system', 'FreeBSD'), ('schema', True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(self.native | {key: value})

    def test_changed_bytes_owner_and_extra_dependency_are_rejected(self):
        for kind in ('sha', 'owner', 'extra', 'resolved'):
            native = deepcopy(self.native)
            if kind == 'sha':
                native['paths']['/usr/pkg/bin/sudo']['sha256'] = '0'*64
            elif kind == 'owner':
                native['paths']['/usr/pkg/bin/sudo']['owner'] = 'sudo-1.9.0'
            elif kind == 'resolved':
                native['paths']['/usr/pkg/bin/sudo']['path'] = '/tmp/unsafe'
            else:
                native['dependencies'] = ['extra-1.0', 'sudo-1.9.17p1']
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.verify(native)

    def test_changed_native_configuration_failed_query_or_stderr_cannot_pass(self):
        for result in ({'exit': 0, 'stdout': '/other/db\n', 'stderr': ''}, {'exit': 1, 'stdout': '', 'stderr': ''},
                       {'exit': 0, 'stdout': '/usr/pkg/pkgdb\n', 'stderr': 'warning'}):
            with self.subTest(result=result), self.assertRaises(ValueError):
                self.verify(query=lambda argv: result)

    def test_unprotected_native_configuration_fails_before_any_query(self):
        def check_path(value, directory=False, single=False):
            if str(value) == '/etc/pkg_install.conf':
                self.assertTrue(single)
                raise ValueError('unsafe native configuration')
            return Path(value)
        with patch('platform.system', return_value='NetBSD'), patch('platform.release', return_value='11.1'), \
                patch.object(Path, 'exists', return_value=True), \
                patch('lurker_lab.suites.netbsd.netbsd_context.root_path', side_effect=check_path), \
                patch('lurker_lab.suites.netbsd.netbsd_context.sha256_file', return_value=self.sha):
            with self.assertRaisesRegex(ValueError, 'unsafe native configuration'):
                verify_context(self.native, self.query)
        self.assertEqual(self.commands, [])
