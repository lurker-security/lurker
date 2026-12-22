from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.packages.installed_helper import installed_helper, installed_package_unchanged


class InstalledHelperControls(unittest.TestCase):
    def case(self):
        def check(name, value):
            if not value:
                raise CaseFailed(name)
        return SimpleNamespace(check=Mock(side_effect=check), add_evidence=Mock())

    def test_each_layout_resolves_only_the_helper_beside_its_verified_cli(self):
        for layout, cli in (('linux','/usr/lib/lurker/bin/lurker'), ('pkg','/usr/local/bin/lurker'),
                            ('netbsd','/usr/pkg/bin/lurker'), ('openbsd','/usr/local/bin/lurker'),
                            ('macos','/opt/srv/build/lurker/protected/macos-apps/'+'a'*32+'/Lurker.app/Contents/MacOS/lurker')):
            helper = cli.rsplit('/', 1)[0]+'/lurker-helper'
            name = 'Contents/MacOS/lurker-helper' if layout == 'macos' else helper.lstrip('/')
            record = {'sha256':'b'*64} | ({'mode':0o755,'bytes':8} if layout == 'macos' else {'executable':True})
            state = {'installed':{'path':cli,'layout':layout,'files':{name:record},'sha256':'c'*64}}
            case = self.case()
            with patch('lurker_lab.suites.packages.installed_helper.installed_candidate', return_value=cli) as admission:
                self.assertEqual(installed_helper(case,state),helper)
            admission.assert_called_once_with(case,state)
            case.check.assert_called_once_with('installed-helper-admitted',True)
            self.assertEqual(case.add_evidence.call_args.args[1]['sha256'],'b'*64)

    def test_missing_link_nonexecutable_or_malformed_helper_record_is_not_admitted(self):
        for record in (None, {'symlink':'/tmp/foreign-helper'}, {'sha256':'b'*64,'executable':False},
                       {'sha256':'b'*64,'executable':1}, {'sha256':'not-a-digest','executable':True}):
            state={'installed':{'layout':'linux','files':{'usr/lib/lurker/bin/lurker-helper':record},'sha256':'c'*64}}
            case=self.case()
            with patch('lurker_lab.suites.packages.installed_helper.installed_candidate',return_value='/usr/lib/lurker/bin/lurker'):
                with self.assertRaisesRegex(CaseFailed,'installed-helper-admitted'):
                    installed_helper(case,state)
            case.add_evidence.assert_not_called()

    def test_failed_package_admission_cannot_be_replaced_with_helper_path_lookup(self):
        case=self.case()
        with patch('lurker_lab.suites.packages.installed_helper.installed_candidate',side_effect=CaseFailed('installed-artifact-match')):
            with self.assertRaisesRegex(CaseFailed,'installed-artifact-match'):
                installed_helper(case,{})
        case.check.assert_not_called()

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
