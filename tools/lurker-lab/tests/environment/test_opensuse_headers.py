import unittest

from lurker_lab.environment.opensuse_headers import header_plan, kernel_cohort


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
                        for name, arch in (('kernel-default-devel', 'x86_64'), ('kernel-devel', 'noarch')))
        return '<stream><install-summary need-reboot="0" packages-to-change="2"><to-install>'+items+'</to-install></install-summary></stream>'

    def test_reduced_cloud_kernel_uses_its_native_full_kernel_provider(self):
        cohort = kernel_cohort(self.provides, self.release)
        self.assertEqual(cohort['edition'], '6.12.0-160100.8.1')
        self.assertEqual(cohort['source_revision'], self.revision)
        self.assertEqual([r['name'] for r in header_plan(self.plan(), cohort)], ['kernel-default-devel', 'kernel-devel'])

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
                     self.plan().replace('packages-to-change="2"', 'packages-to-change="3"'),
                     self.plan().replace('arch="x86_64"', 'arch="aarch64"')):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                header_plan(plan, kernel_cohort(self.provides, self.release))
