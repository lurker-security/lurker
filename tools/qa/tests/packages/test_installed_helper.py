import unittest
from unittest.mock import patch

from lurker_lab.suites.packages.installed_helper import installed_package_unchanged


class InstalledPackageChecks(unittest.TestCase):
    def test_final_package_observation_is_fresh_for_every_unix_layout(self):
        for layout in ('linux','pkg','netbsd','openbsd'):
            state={'installed':{'layout':layout,'files':{'fixed':'inventory'}}}
            with patch('lurker_lab.suites.packages.installed_helper.observe_files',return_value={'bytes_match':False,'admin_owned':True}) as observe:
                self.assertFalse(installed_package_unchanged(state)['bytes_match'])
            observe.assert_called_once_with(state['installed']['files'],layout=layout)

    def test_mac_final_observation_keeps_its_original_active_package_transaction(self):
        state={'installed':{'layout':'macos','transaction':'a'*32}}
        with patch('lurker_lab.suites.packages.installed_helper.macos_candidate',return_value={'bytes_match':True,'admin_owned':True}) as observe:
            self.assertTrue(installed_package_unchanged(state)['bytes_match'])
        observe.assert_called_once_with(state['installed'],state)
