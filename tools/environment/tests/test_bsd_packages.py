import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.environment.bsd_packages import candidate, installed, one_version, repository_state
from lurker_lab.environment.packages import package_adapter


class BSDPackageTests(unittest.TestCase):
    def test_profile_requires_cms_support_without_pinning_a_patch_release(self):
        from lurker_lab.environment.profiles import load_profile
        from lurker_lab.environment.packages import satisfies
        with patch("lurker_lab.environment.packages.command") as run:
            for target, name, rule in (("openbsd", "openssl", "openssl->=3.0"), ("netbsd", "bash", "bash>=5")):
                profile = load_profile(target)
                for status in (0, 1):
                    run.return_value.returncode = status
                    self.assertEqual(satisfies(profile, name, "installed"), status == 0)
                    self.assertEqual(run.call_args.args[0][-1], rule)
                self.assertFalse(satisfies(profile, name, None))

    def test_coinstalled_openbsd_branches_prefer_latest_release_unless_locked(self):
        catalog = 'openssl-3.5.10v0\nopenssl-4.0.3v0\n'
        with patch('lurker_lab.environment.bsd_packages.query', return_value=catalog):
            for version in ('3.5.10v0', '4.0.3v0'):
                self.assertEqual(installed('pkg_add', 'openssl', version), version)
                self.assertEqual(package_adapter('pkg_add', '/usr/local/bin/sudo', {'openssl': version}).installed('openssl'), version)
            self.assertEqual(installed('pkg_add', 'openssl'), '4.0.3v0')
            self.assertEqual(candidate('pkg_add', 'openssl', '/usr/bin/sudo'), '4.0.3v0')
            with self.assertRaises(ValueError):
                installed('pkg_add', 'openssl', '4.1.0v0')
            with self.assertRaises(ValueError):
                installed('pkgin', 'openssl', '4.0.3v0')
        with patch('lurker_lab.environment.bsd_packages.query', return_value='openssl-3.5.10v0\n'):
            self.assertEqual(installed('pkg_add', 'openssl', '4.0.3v0'), '3.5.10v0')

    def test_stable_openssl_update_does_not_hide_a_newer_base_branch(self):
        catalog = 'openssl-3.5.10v0 (installed)\nopenssl-3.5.9v0\nopenssl-4.0.3v0\n'
        with patch('lurker_lab.environment.bsd_packages.query', return_value=catalog) as query:
            self.assertEqual(candidate('pkg_add', 'openssl', '/usr/local/bin/sudo'), '4.0.3v0')
            query.assert_called_once_with(['/usr/sbin/pkg_info', '-a', '-Q', 'openssl'])

    def test_catalog_filter_uses_exact_package_stems(self):
        text = "processing remote summary\n\nboost-headers-1.92.0  C++ headers\nboost-libs-1.92.0 C++ libs\n"
        self.assertEqual(one_version(text, "boost-headers", required=True), "1.92.0")
        self.assertIsNone(one_version(text, "boost", required=False))
        text = "debug-xdotool-4.20260303.1v0\nxdotool-4.20260303.1v0\n"
        self.assertEqual(one_version(text, "xdotool", required=True), "4.20260303.1v0")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            one_version("python-3.13\npython-3.14\n", "python", required=True)

    def test_only_openbsd_needs_a_specific_branch_to_avoid_a_prompt(self):
        self.assertEqual(package_adapter("pkgin", "sudo").argument("cmake", "4.4.3"), "cmake")
        self.assertEqual(package_adapter("pkg_add", "sudo").argument("cmake", "4.4.3"), "cmake-4.4.3")

    def test_openbsd_unrelated_stable_match_does_not_hide_a_base_repository_package(self):
        stable = 'debug-xwayland-24.1.15\nxwayland-24.1.15\n'
        all_repositories = stable+'wayland-1.26.0\nwayland-protocols-1.49\n'
        with patch('lurker_lab.environment.bsd_packages.query', side_effect=[stable, all_repositories]) as query:
            self.assertEqual(candidate('pkg_add', 'wayland', '/usr/local/bin/sudo'), '1.26.0')
            self.assertEqual(query.call_args_list[1].args[0], ['/usr/sbin/pkg_info', '-a', '-Q', 'wayland'])
        for remaining in (stable, all_repositories+'wayland-1.25.0\n'):
            with self.subTest(remaining=remaining), \
                    patch('lurker_lab.environment.bsd_packages.query', side_effect=[stable, remaining]):
                with self.assertRaises(ValueError):
                    candidate('pkg_add', 'wayland', '/usr/local/bin/sudo')

    def test_duplicate_netbsd_versions_use_the_native_no_install_plan(self):
        catalog = 'pkgconf-2.3.0 API replacement\npkgconf-3.0.7 API replacement\n'
        for version in ('2.3.0', '3.0.7'):
            with self.subTest(version=version), \
                    patch('lurker_lab.environment.bsd_packages.netbsd_available', return_value=catalog), \
                    patch('lurker_lab.environment.bsd_packages.query', return_value='1 package to install:\npkgconf-'+version+'\n') as query:
                self.assertEqual(candidate('pkgin', 'pkgconf', '/usr/pkg/bin/sudo'), version)
                self.assertEqual(query.call_args.args[0], ['/usr/pkg/bin/sudo', '-n', '/usr/pkg/bin/pkgin',
                                                          '-n', '-p', 'install', 'pkgconf'])

    def test_unproven_native_selection_and_ambiguous_openbsd_catalog_remain_errors(self):
        catalog = 'pkgconf-2.3.0\npkgconf-3.0.7\n'
        for plan in (catalog, 'pkgconf-4.0\n', 'no changes\n'):
            with self.subTest(plan=plan), \
                    patch('lurker_lab.environment.bsd_packages.netbsd_available', return_value=catalog), \
                    patch('lurker_lab.environment.bsd_packages.query', return_value=plan):
                with self.assertRaises(ValueError):
                    candidate('pkgin', 'pkgconf', '/usr/pkg/bin/sudo')
        with patch('lurker_lab.environment.bsd_packages.query', return_value=catalog) as query:
            with self.assertRaises(ValueError):
                candidate('pkg_add', 'pkgconf', '/usr/local/bin/sudo')
            self.assertEqual(query.call_count, 1)

    def test_private_native_repository_and_preference_files_are_frozen_without_permission_changes(self):
        config = 'https://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/$arch/11.0/All\n'
        for preferred in (None, 'pkgconf<3.0\n'):
            response = 'absent\n' if preferred is None else 'present\n'+preferred
            with self.subTest(preferred=preferred), \
                    patch.object(Path, 'read_text', side_effect=PermissionError('root-only native configuration')), \
                    patch('lurker_lab.environment.bsd_packages.netbsd_available', return_value='pkgconf-3.0.7\n'), \
                    patch('lurker_lab.environment.bsd_packages.query', side_effect=[config, response]) as query:
                state = repository_state('pkgin', '/usr/pkg/bin/sudo')
            self.assertEqual(state['configuration_sha256'], hashlib.sha256(config.encode()).hexdigest())
            self.assertEqual(state['preferences']['content'], preferred)
            self.assertEqual(state['preferences']['present'], preferred is not None)
            self.assertEqual(query.call_args_list[0].args[0], ['/usr/pkg/bin/sudo', '-n', '/bin/cat',
                                                             '/usr/pkg/etc/pkgin/repositories.conf'])
            self.assertEqual(query.call_args_list[1].args[0][:4], ['/usr/pkg/bin/sudo', '-n', '/bin/sh', '-c'])

    def test_incomplete_preference_observations_do_not_create_a_repository_lock(self):
        with patch('lurker_lab.environment.bsd_packages.netbsd_available', return_value='catalog'), \
                patch('lurker_lab.environment.bsd_packages.query', side_effect=['repository', 'absent\nignored data']):
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                repository_state('pkgin', '/usr/pkg/bin/sudo')


if __name__ == "__main__":
    unittest.main()
