from pathlib import Path
from subprocess import CompletedProcess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.environment.opensuse_headers import header_plan, kernel_cohort, package_state, prepare
from lurker_lab.common.records import read_json


class OpensuseHeaderPlanTests(unittest.TestCase):
    release = '6.12.0-160100.8-default'
    revision = '81f50053872c1af8c02aca3b336d9ed16594a585'
    provides = ('kernel-uname-r = 6.12.0-160100.8-default\n'
                'kernel-uname-r = 6.12.0-160100.8-default\n'
                'kernel-default(x86-64) = 6.12.0-160100.8.1\n'
                'kernel-default-base = 6.12.0-160100.8.1.160100.3.13\n'
                'kernel-srchash-81f50053872c1af8c02aca3b336d9ed16594a585\n')

    def plan(self):
        items = ''.join('<solvable type="package" name="'+name+'" edition="6.12.0-160100.8.1" arch="'+arch+'">'
                        '<description>GIT Revision: '+self.revision+'\nGIT Branch: SL-16.1-GA</description></solvable>'
                        for name, arch in (('kernel-default-devel', 'x86_64'), ('kernel-devel', 'noarch'), ('kernel-source', 'noarch')))
        return '<stream><install-summary need-reboot="0" packages-to-change="3"><to-install>'+items+'</to-install></install-summary></stream>'

    def test_reduced_cloud_kernel_uses_its_native_full_kernel_provider(self):
        cohort = kernel_cohort(self.provides, self.release)
        self.assertEqual(cohort['edition'], '6.12.0-160100.8.1')
        self.assertEqual(cohort['source_revision'], self.revision)
        self.assertEqual([r['name'] for r in header_plan(self.plan(), cohort)], ['kernel-default-devel', 'kernel-devel', 'kernel-source'])

    def test_unknown_flavor_foreign_release_and_ambiguous_sources_are_refused(self):
        inputs = [(self.provides, self.release+'-other'), (self.provides, '6.12.0-160100.9-default'),
                  (self.provides+'kernel-srchash-'+('f'*40)+'\n', self.release),
                  (self.provides+'kernel-default(x86-64) = 6.12.0-160100.9.1\n', self.release)]
        for provides, release in inputs:
            with self.subTest(release=release), self.assertRaises(ValueError):
                kernel_cohort(provides, release)

    def test_other_sources_or_versions_cannot_replace_the_running_cohort(self):
        for before, after in ((self.revision, 'f'*40), ('6.12.0-160100.8.1', '6.12.0-160100.9.1')):
            with self.subTest(after=after), self.assertRaises(ValueError):
                header_plan(self.plan().replace(before, after), kernel_cohort(self.provides, self.release))

    def test_plan_cannot_reboot_remove_upgrade_or_install_a_boot_kernel(self):
        for plan in (self.plan().replace('need-reboot="0"', 'need-reboot="1"'),
                     self.plan().replace('to-install', 'to-upgrade'),
                     self.plan().replace('kernel-default-devel', 'kernel-default'),
                     self.plan().replace('packages-to-change="3"', 'packages-to-change="4"'),
                     self.plan().replace('arch="x86_64"', 'arch="aarch64"')):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                header_plan(plan, kernel_cohort(self.provides, self.release))

    def test_only_declared_auxiliary_packages_can_join_the_native_plan(self):
        extra = ''.join(f'<solvable type="package" name="{name}" edition="1.0-1" arch="x86_64"/>'
                        for name in ('cpp13', 'fipscheck', 'libfipscheck1'))
        data = self.plan().replace('</to-install>', extra+'</to-install>').replace('packages-to-change="3"', 'packages-to-change="6"')
        cohort = kernel_cohort(self.provides, self.release)
        self.assertEqual(len(header_plan(data, cohort)), 6)
        with self.assertRaisesRegex(ValueError, 'unapproved'):
            header_plan(data.replace('cpp13', 'grub2'), cohort)

    def test_previously_installed_matching_target_can_complete_a_partial_install(self):
        data = self.plan().replace('packages-to-change="3"', 'packages-to-change="2"')
        start = data.index('<solvable')
        end = data.index('</solvable>')+len('</solvable>')
        data = data[:start]+data[end:]
        cohort = kernel_cohort(self.provides, self.release)
        self.assertEqual(len(header_plan(data, cohort, {'kernel-default-devel'})), 2)
        with self.assertRaises(ValueError):
            header_plan(data, cohort)

    def test_native_install_freezes_its_plan_and_rechecks_owner_cohort_and_headers(self):
        identity = SimpleNamespace(host_id='opensuse', system='Linux', arch='x86_64', release=self.release, sudo='/usr/bin/sudo')
        cohort = kernel_cohort(self.provides, self.release)
        owner = {'token': 'native-owner'}
        lock = Mock(inspect=Mock(return_value=owner))
        with tempfile.TemporaryDirectory() as temporary, \
                patch('lurker_lab.environment.opensuse_headers.headers', side_effect=[{'status': 'blocked'}, {'status': 'ready'}]), \
                patch('lurker_lab.environment.opensuse_headers.native_cohort', return_value=cohort), \
                patch('lurker_lab.environment.opensuse_headers.installed_targets', side_effect=[set(), {'kernel-devel', 'kernel-default-devel', 'kernel-source'}]), \
                patch('lurker_lab.environment.opensuse_headers.package_state', side_effect=lambda rows: {
                    item['name']: {'expected': item, 'ready': True} for item in rows}), \
                patch('lurker_lab.environment.opensuse_headers.trusted_path'):
            def run(argv, **kwargs):
                if '--dry-run' in argv:
                    return CompletedProcess(argv, 0, self.plan(), '')
                started = read_json(Path(temporary)/'opensuse-kernel-headers.json')
                self.assertEqual(started['status'], 'started')
                self.assertEqual({v['edition'] for v in started['requested']}, {cohort['edition']})
                self.assertEqual(argv[-3:], [name+'='+cohort['edition'] for name in ('kernel-default-devel', 'kernel-devel', 'kernel-source')])
                return CompletedProcess(argv, 0, 'native install completed', '')
            with patch('lurker_lab.environment.opensuse_headers.command', side_effect=run) as command:
                changes, record = prepare(identity, temporary, lock, owner, apply=True)
            self.assertEqual(record['status'], 'ready')
            self.assertEqual(len(changes), 1)
            self.assertEqual(command.call_count, 2)

    def test_read_only_and_complete_headers_never_invoke_an_installer(self):
        identity = SimpleNamespace(host_id='opensuse', system='Linux', arch='x86_64', release=self.release)
        for apply, status in ((False, 'blocked'), (False, 'ready'), (True, 'ready')):
            with self.subTest(apply=apply, status=status), tempfile.TemporaryDirectory() as temporary, \
                    patch('lurker_lab.environment.opensuse_headers.headers', return_value={'status': status}), \
                    patch.object(Path, 'is_file', return_value=True), \
                    patch('lurker_lab.environment.opensuse_headers.command') as command:
                self.assertEqual(prepare(identity, temporary, None, {}, apply=apply)[0], [])
                command.assert_not_called()

    def test_prepared_headers_without_filesystem_sources_still_request_the_matching_source(self):
        identity = SimpleNamespace(host_id='opensuse', system='Linux', arch='x86_64', release=self.release, sudo='/usr/bin/sudo')
        cohort = kernel_cohort(self.provides, self.release)
        with tempfile.TemporaryDirectory() as temporary, \
                patch('lurker_lab.environment.opensuse_headers.headers', return_value={'status': 'ready'}), \
                patch.object(Path, 'is_file', return_value=False), \
                patch('lurker_lab.environment.opensuse_headers.native_cohort', return_value=cohort), \
                patch('lurker_lab.environment.opensuse_headers.installed_targets', return_value={'kernel-devel', 'kernel-default-devel'}), \
                patch('lurker_lab.environment.opensuse_headers.trusted_path'), \
                patch('lurker_lab.environment.opensuse_headers.command', return_value=CompletedProcess([], 104, '', '')) as command:
            prepare(identity, temporary, None, {}, apply=True)
            command.assert_called_once()
            self.assertIn('kernel-source='+cohort['edition'], command.call_args.args[0])
            self.assertIn('--dry-run', command.call_args.args[0])

    def test_failed_plan_or_changed_lock_cannot_start_installation(self):
        identity = SimpleNamespace(host_id='opensuse', system='Linux', arch='x86_64', release=self.release, sudo='/usr/bin/sudo')
        cohort = kernel_cohort(self.provides, self.release)
        for exit_code in (0, 104):
            with self.subTest(exit=exit_code), tempfile.TemporaryDirectory() as temporary, \
                    patch('lurker_lab.environment.opensuse_headers.headers', return_value={'status': 'blocked'}), \
                    patch('lurker_lab.environment.opensuse_headers.native_cohort', return_value=cohort), \
                    patch('lurker_lab.environment.opensuse_headers.installed_targets', return_value=set()), \
                    patch('lurker_lab.environment.opensuse_headers.trusted_path'), \
                    patch('lurker_lab.environment.opensuse_headers.command', return_value=CompletedProcess([], exit_code, self.plan(), '')) as command:
                if exit_code == 0:
                    with self.assertRaisesRegex(RuntimeError, 'machine lock'):
                        prepare(identity, temporary, Mock(inspect=Mock(return_value={'token': 'other'})), {}, apply=True)
                else:
                    changes, record = prepare(identity, temporary, None, {}, apply=True)
                    self.assertEqual(changes, [])
                    self.assertEqual(record['status'], 'blocked')
                self.assertEqual(command.call_count, 1)

    def test_failed_native_postcondition_preserves_the_started_installation_record(self):
        identity = SimpleNamespace(host_id='opensuse', system='Linux', arch='x86_64', release=self.release, sudo='/usr/bin/sudo')
        cohort = kernel_cohort(self.provides, self.release)
        with tempfile.TemporaryDirectory() as temporary, \
                patch('lurker_lab.environment.opensuse_headers.headers', return_value={'status': 'blocked'}), \
                patch('lurker_lab.environment.opensuse_headers.native_cohort', return_value=cohort), \
                patch('lurker_lab.environment.opensuse_headers.installed_targets', return_value=set()), \
                patch('lurker_lab.environment.opensuse_headers.trusted_path'), \
                patch('lurker_lab.environment.opensuse_headers.command', return_value=CompletedProcess([], 0, self.plan(), '')):
            with self.assertRaisesRegex(RuntimeError, 'after installation'):
                prepare(identity, temporary, Mock(inspect=Mock(return_value={})), {}, apply=True)
            self.assertEqual(read_json(Path(temporary)/'opensuse-kernel-headers.json')['status'], 'started')

    def test_another_host_is_rejected_before_native_observation(self):
        with patch('lurker_lab.environment.opensuse_headers.headers') as headers:
            with self.assertRaises(ValueError):
                prepare(SimpleNamespace(host_id='macos', system='Darwin', arch='arm64'), None, None, {}, apply=True)
            headers.assert_not_called()

    def test_managed_versions_are_checked_by_version_and_architecture(self):
        item = {'name': 'cpp13', 'edition': '13.4.0-1', 'arch': 'x86_64'}
        for exit_code, output, ready in [(0, '13.4.0-1\tx86_64\n', True), (0, '13.4.0-1\ti586\n', False),
                                          (0, '13.4.0-2\tx86_64\n', False), (1, '', False)]:
            with self.subTest(output=output), patch('lurker_lab.environment.opensuse_headers.command',
                    return_value=CompletedProcess([], exit_code, output, '')):
                self.assertEqual(package_state([item])['cpp13']['ready'], ready)
        with patch('lurker_lab.environment.opensuse_headers.command') as command:
            with self.assertRaises(ValueError):
                package_state([dict(item, name='kernel-default')])
            command.assert_not_called()

    def test_verify_detects_a_removed_auxiliary_package_with_unchanged_header_files(self):
        identity = SimpleNamespace(host_id='opensuse', system='Linux', arch='x86_64', release=self.release)
        cohort = kernel_cohort(self.provides, self.release)
        expected = {'cohort': cohort, 'managed_packages': [{'name': 'cpp13', 'edition': '13.4.0-1', 'arch': 'x86_64'}]}
        with tempfile.TemporaryDirectory() as temporary, \
                patch('lurker_lab.environment.opensuse_headers.headers', return_value={'status': 'ready'}), \
                patch('lurker_lab.environment.opensuse_headers.native_cohort', return_value=cohort), \
                patch('lurker_lab.environment.opensuse_headers.command', return_value=CompletedProcess([], 1, '', '')) as command:
            changes, record = prepare(identity, temporary, None, {}, apply=False, expected=expected)
            self.assertEqual(changes, [])
            self.assertEqual(record['status'], 'blocked')
            self.assertFalse(record['packages_ready'])
            self.assertEqual(record['managed_packages'], expected['managed_packages'])
            self.assertEqual(command.call_count, 1)
            self.assertEqual(command.call_args.args[0][0], '/usr/bin/rpm')

    def test_apply_restores_a_frozen_auxiliary_package_when_header_files_remain_ready(self):
        identity = SimpleNamespace(host_id='opensuse', system='Linux', arch='x86_64', release=self.release, sudo='/usr/bin/sudo')
        cohort = kernel_cohort(self.provides, self.release)
        item = {'name': 'cpp13', 'edition': '13.4.0-1', 'arch': 'x86_64'}
        expected = {'cohort': cohort, 'managed_packages': [item]}
        plan = '<stream><install-summary need-reboot="0" packages-to-change="1"><to-install>' \
               '<solvable type="package" name="cpp13" edition="13.4.0-1" arch="x86_64"/>' \
               '</to-install></install-summary></stream>'
        installed = False
        def run(argv, **kwargs):
            nonlocal installed
            if argv[0] == '/usr/bin/rpm':
                return CompletedProcess(argv, 0 if installed else 1, '13.4.0-1\tx86_64\n' if installed else '', '')
            if '--dry-run' in argv:
                self.assertIn('cpp13=13.4.0-1', argv)
                return CompletedProcess(argv, 0, plan, '')
            self.assertEqual(argv[-1], 'cpp13=13.4.0-1')
            installed = True
            return CompletedProcess(argv, 0, '', '')
        with tempfile.TemporaryDirectory() as temporary, \
                patch('lurker_lab.environment.opensuse_headers.headers', return_value={'status': 'ready'}), \
                patch('lurker_lab.environment.opensuse_headers.native_cohort', return_value=cohort), \
                patch('lurker_lab.environment.opensuse_headers.installed_targets', return_value={'kernel-devel', 'kernel-default-devel', 'kernel-source'}), \
                patch('lurker_lab.environment.opensuse_headers.trusted_path'), \
                patch('lurker_lab.environment.opensuse_headers.command', side_effect=run):
            changes, record = prepare(identity, temporary, Mock(inspect=Mock(return_value={})), {}, apply=True, expected=expected)
            self.assertEqual(len(changes), 1)
            self.assertTrue(record['packages_ready'])
            self.assertEqual(record['managed_packages'], [item])
            self.assertFalse(record['before_packages']['cpp13']['ready'])
            self.assertTrue(record['package_state']['cpp13']['ready'])
