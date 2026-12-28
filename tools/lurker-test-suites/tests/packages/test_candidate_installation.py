import dataclasses
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import historical_tools  # noqa: F401
from lurker_lab.common.transport.ssh import Identity, NATIVE_IDENTITIES
from lurker_lab.suites.packages.candidate_installation import admit_candidate, compatible_target, verify_arch_dependencies
from lurker_lab.suites.cases import CaseBlocked


class CandidateTargetTests(unittest.TestCase):
    def setUp(self):
        self.identity = Identity('archlinux', 'Linux', 'x86_64', '7.3.8-arch1-1', 'arch', '',
                                 1401, '/home/test', 'machine', 'boot', '/usr/bin/sudo')
        self.package = {'host': 'archlinux', 'os': 'Linux', 'arch': 'x86_64', 'release': '7.3.7-arch1-1',
                        'native': {'distribution': 'arch', 'architecture': 'x86_64', 'glibc_floor': '2.43'}}

    def test_saved_arch_package_matches_after_kernel_update(self):
        self.assertTrue(compatible_target(self.identity, self.package))

    def test_kernel_update_requires_matching_audited_arch_target(self):
        for change in ({'host_id': 'debian'}, {'system': 'FreeBSD'}, {'arch': 'aarch64'}, {'distribution': 'debian'}):
            with self.subTest(change=change):
                self.assertFalse(compatible_target(dataclasses.replace(self.identity, **change), self.package))
        for change in ({'architecture': 'aarch64'}, {'distribution': 'fedora'}, {'glibc_floor': '--force'}):
            with self.subTest(change=change):
                native = self.package['native'] | change
                self.assertFalse(compatible_target(self.identity, self.package | {'native': native}))

    def test_other_targets_record_kernel_changes_without_requiring_a_rebuild(self):
        for host, (system, arch, distribution) in NATIVE_IDENTITIES.items():
            if host == 'archlinux':
                continue
            with self.subTest(host=host):
                identity = dataclasses.replace(self.identity, host_id=host, system=system, arch=arch,
                                               distribution=distribution or '', release='new')
                package = {'host': host, 'os': system, 'arch': arch, 'release': 'old', 'native': {}}
                self.assertTrue(compatible_target(identity, package))
                self.assertTrue(compatible_target(identity, package | {'release': identity.release}))
                for name in ('host', 'os', 'arch'):
                    self.assertFalse(compatible_target(identity, package | {name: 'other'}))
                if distribution:
                    self.assertFalse(compatible_target(dataclasses.replace(identity, distribution='other'), package))

    def test_in_place_runtime_dependency_check_uses_read_only_native_query(self):
        case = Mock()
        case.operation.side_effect = ({'exit': 0, 'retained': False}, {'exit': 127, 'retained': False})
        inputs = SimpleNamespace(source='/source', environment={'PATH': '/usr/bin'})
        verify_arch_dependencies(case, inputs, self.package)
        argv = case.operation.call_args.args[1]
        self.assertEqual(argv[:6], ['/usr/bin/pacman', '--config', '/etc/pacman.conf', '--color', 'never', '-T'])
        self.assertIn('glibc>=2.43', argv)
        case.block.assert_not_called()
        verify_arch_dependencies(case, inputs, self.package)
        case.block.assert_called_once_with('setup', {'capability': 'saved-arch-runtime-dependencies'})

    def test_same_kernel_still_requires_the_audited_arch_metadata(self):
        package = self.package | {'release': self.identity.release}
        self.assertTrue(compatible_target(self.identity, package))
        for change in ({'architecture': 'aarch64'}, {'distribution': 'fedora'}, {'glibc_floor': None}):
            with self.subTest(change=change):
                self.assertFalse(compatible_target(self.identity, package | {'native': package['native'] | change}))

    def in_place_reuse(self, results):
        package = self.package | {'release': self.identity.release, 'round': 'origin', 'sha256': 'a' * 64,
                                  'path': 'evidence/candidate.pkg.tar.zst', 'bytes': 100, 'version': '1',
                                  'files': {'usr/bin/lurker': {'symlink': '../lib/lurker/bin/lurker'}}}
        state = {'retained': [], 'artifacts': []}
        context = {'identity': self.identity, 'state': state, 'archive': '/archive', 'lock': {},
                   'inputs': SimpleNamespace(source='/source', environment={})}
        case = Mock(retained=[], evidence=[], steps=[], cleanup='clean')
        case.operation.side_effect = results
        case.block.side_effect = CaseBlocked('setup')
        namespace = 'lurker_lab.suites.packages.candidate_installation.'
        with (patch(namespace + 'installation_check', return_value=case),
              patch(namespace + 'observe_files', return_value={'bytes_match': True, 'admin_owned': True}),
              patch(namespace + 'native_install') as install):
            evidence, restore = admit_candidate({'package': package}, {}, 'b' * 64, {}, None, context,
                                                {'ready': True}, Mock())
        install.assert_not_called()
        self.assertIsNone(restore)
        if evidence['status'] == 'blocked':
            self.assertNotIn('installed', state)
            self.assertEqual(state['artifacts'], [])
        return case, evidence

    def test_same_kernel_blocks_in_place_reuse_without_runtime_dependencies(self):
        case, evidence = self.in_place_reuse([{'exit': 127, 'retained': False}])
        self.assertEqual(evidence['status'], 'blocked')
        case.block.assert_called_once_with('setup', {'capability': 'saved-arch-runtime-dependencies'})

    def test_existing_arch_files_need_the_pacman_registration_and_inventory(self):
        success = {'exit': 0, 'retained': False}
        root = Path(self.enterContext(TemporaryDirectory()))
        registration, inventory = root / 'version', root / 'files'
        files = '/usr/\n/usr/bin/\n/usr/bin/lurker\n'
        for version, listing, expected in (
                ('lurker 1-1', files, 'ready'),
                ('lurker 2-1', files, 'blocked'),
                ('', files, 'blocked'),
                ('lurker 1-1', '/usr/\n/usr/bin/\n', 'blocked'),
                ('lurker 1-1', files + '/usr/bin/lurker\n', 'blocked'),
                ('lurker 1-1', files + '/usr/bin/extra\n', 'blocked')):
            with self.subTest(version=version, listing=listing):
                registration.write_text(version + '\n')
                inventory.write_text(listing)
                case, evidence = self.in_place_reuse([success, success | {'log': registration},
                                                      success | {'log': inventory}])
                self.assertEqual(evidence['status'], expected)
                if expected == 'ready':
                    self.assertEqual(evidence['installation'], 'verified-in-place')
                    commands = [call.args[1][-2:] for call in case.operation.call_args_list]
                    self.assertEqual(commands[1:], [['-Q', 'lurker'], ['-Qql', 'lurker']])
                else:
                    case.block.assert_called_once_with('setup', {'capability': 'saved-arch-registration'})


class PackageOnlyInstallTests(unittest.TestCase):
    def test_saved_deb_uses_verified_file_and_preserves_install_assertions(self):
        from lurker_lab.suites.packages.candidate_installation import native_install
        from lurker_lab.common.records import json_bytes

        case = Mock(plan={"schema": 3}, retained=[])
        candidate = {"path": "/private/lurker.deb", "bytes": 42, "sha256": "d" * 64, "files": {}}
        context = {"identity": SimpleNamespace(host_id="debian", sudo="/usr/bin/sudo"),
                   "state": {"candidate": candidate, "artifacts": []}, "lock": {}, "assets": {},
                   "inputs": SimpleNamespace(source="/private", environment={})}
        case.operation.return_value = {"exit": 0}
        result = {"exit": 0, "argv": ["dpkg"], "duration_ms": 10, "published_log": "install", "status": "completed"}
        prefix = "lurker_lab.suites.packages.deb_install."
        with (patch("lurker_build.engine.source_check.source_clean", side_effect=AssertionError("no Git")),
              patch("lurker_build.engine.deb_build.build_deb", side_effect=AssertionError("no package creation")),
              patch(prefix + "initial_installation") as initial,
              patch(prefix + "decode_operation", return_value={"transaction": "txn", "ready": True}),
              patch(prefix + "native_action", return_value=(result, {"files": {"bytes_match": True, "admin_owned": True}}, 0))):
            native_install(case, context, "txn")
        initial.assert_called_once_with(case, context["inputs"])
        self.assertEqual(case.operation.call_args.kwargs["control_input"], json_bytes({
            "schema": 1, "action": "prepare", "transaction": "txn", "lock": {},
            "package": candidate["path"], "bytes": 42, "sha256": candidate["sha256"]}))
        self.assertEqual([call.args for call in case.check.call_args_list],
                         [("candidate-install-exit", 0), ("installed-bytes-match", True), ("installed-admin-owned", True)])
