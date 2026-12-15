from copy import deepcopy
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.openbsd.openbsd_context import verify_context


class OpenbsdContextControls(unittest.TestCase):
    def setUp(self):
        self.sha = hashlib.sha256(b'inert native runtime').hexdigest()
        self.toolchain = {'files': {'/usr/bin/perl': self.sha}, 'directories': ['/usr/libdata/perl5']}
        self.native = {'schema': 1, 'system': 'OpenBSD', 'release': '8.0', 'architecture': 'amd64', 'database': '/var/db/pkg',
                       'dependencies': {'security/sudo,-main': ['sudo-*', 'sudo-1.9.17.2p1']}, 'wantlibs': ['c.104.0'],
                       'paths': {'/usr/local/bin/sudo': {'path': '/usr/local/bin/sudo', 'sha256': self.sha,
                                                       'owner': 'sudo-1.9.17.2p1', 'pkgpath': 'security/sudo,-main'}},
                       'toolchain': self.toolchain}
        self.commands = []

    def query(self, argv):
        self.commands.append(argv)
        value = 'sudo-1.9.17.2p1\n' if '-E' in argv else 'security/sudo,-main\n' if '-P' in argv else ''
        return {'exit': 0, 'stdout': value, 'stderr': ''}

    def verify(self, native=None, query=None):
        with patch('platform.system', return_value='OpenBSD'), patch('platform.release', return_value='8.0'), patch('platform.machine', return_value='amd64'), \
                patch('lurker_lab.suites.openbsd.openbsd_context.root_path', side_effect=lambda value, directory=False, single=False: Path(value)), \
                patch('lurker_lab.suites.openbsd.openbsd_context.native_toolchain', return_value=self.toolchain), \
                patch('lurker_lab.suites.openbsd.openbsd_context.sha256_file', return_value=self.sha), \
                patch.object(Path, 'resolve', autospec=True, side_effect=lambda path, strict=False: path):
            return verify_context(self.native if native is None else native, query or self.query)

    def test_runtime_owner_and_exact_registration_are_rechecked_with_fixed_native_commands(self):
        value = self.verify()
        self.assertTrue(value['valid'])
        self.assertEqual(value['dependencies'], self.native['dependencies'])
        self.assertEqual(self.commands, [['/usr/sbin/pkg_info', '-q', '-E', '/usr/local/bin/sudo'],
                                         ['/usr/sbin/pkg_info', '-q', '-P', 'sudo-1.9.17.2p1'],
                                         ['/usr/sbin/pkg_info', '-q', '-e', 'sudo-1.9.17.2p1']])

    def test_wrong_platform_database_missing_runtime_and_changed_toolchain_are_rejected(self):
        for change in ({'system': 'NetBSD'}, {'database': '/other/pkgdb'}, {'schema': True}, {'paths': {}}, {'toolchain': {'files': {}, 'directories': []}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(self.native | change)

    def test_changed_bytes_owner_or_resolved_path_cannot_borrow_the_native_context(self):
        for key, value in [('sha256', '0'*64), ('owner', 'sudo-1.0'), ('path', '/untrusted/replacement')]:
            native = deepcopy(self.native)
            native['paths']['/usr/local/bin/sudo'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(native)

    def test_diagnostic_failure_or_changed_package_path_cannot_pass(self):
        for result in ({'exit': 1, 'stdout': '', 'stderr': ''}, {'exit': 0, 'stdout': 'sudo-1.9.17.2p1\n', 'stderr': 'diagnostic'},
                       {'exit': 0, 'stdout': 'other-1.0\n', 'stderr': ''}):
            with self.subTest(result=result), self.assertRaises(ValueError):
                self.verify(query=lambda argv: result)

    def test_relinked_bytes_require_the_original_protected_input(self):
        original = '/usr/libexec/ld.so'
        archive = {'path': '/usr/share/relink/usr/libexec/ld.so.a', 'sha256': '1'*64}
        native = deepcopy(self.native)
        native['paths'][original] = {'path': original, 'sha256': '2'*64, 'owner': None, 'pkgpath': None}
        with self.assertRaisesRegex(ValueError, 'runtime bytes or resolved path changed'):
            self.verify(native)
        native.update(schema=2, relink={original: archive})
        with patch('lurker_lab.suites.openbsd.openbsd_context.relink_input', return_value=archive) as observe:
            value = self.verify(native)
            self.assertTrue(value['valid'])
            self.assertEqual(value['relinked_runtime'], {original: {'sha256': self.sha, 'input_sha256': archive['sha256']}})
            observe.assert_called_once_with(original, Path(original), 'amd64')
        for changed in (None, archive | {'sha256': '3'*64}, archive | {'path': '/other/input.a'}):
            with (self.subTest(changed=changed), patch('lurker_lab.suites.openbsd.openbsd_context.relink_input', return_value=changed),
                  self.assertRaisesRegex(ValueError, 'relink input changed or is unavailable')):
                self.verify(native)
        native['paths'][original]['sha256'] = self.sha
        with (patch('lurker_lab.suites.openbsd.openbsd_context.relink_input', return_value=None),
              self.assertRaisesRegex(ValueError, 'relink input changed or is unavailable')):
            self.verify(native)

    def test_relink_records_cannot_cover_unobserved_paths_or_local_packages(self):
        archive = {'path': '/usr/share/relink/usr/libexec/ld.so.a', 'sha256': '1'*64}
        with self.assertRaisesRegex(ValueError, 'relink inputs differ'):
            self.verify(self.native | {'schema': 2, 'relink': {'/unobserved/libc.so': archive}})
        with self.assertRaisesRegex(ValueError, 'relink input changed or is unavailable'):
            self.verify(self.native | {'schema': 2, 'relink': {'/usr/local/bin/sudo': archive}})
