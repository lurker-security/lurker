import unittest
from unittest.mock import patch

from lurker_lab.environment.bsd_packages import inventory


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

    def test_openbsd_reports_newest_openssl_and_exact_package_names(self):
        catalog = 'openssl-3.5.10v0\nopenssl-4.0.3v0\nlibfoo-extra-5.0\n'
        with patch('lurker_lab.environment.bsd_packages.command') as run:
            run.return_value.stdout = catalog
            self.assertEqual(inventory("pkg_add", ["openssl", "libfoo"]), {"openssl": "4.0.3v0", "libfoo": None})
