from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case
from lurker_lab.suites.planning.catalog import assertion,key_for
from lurker_lab.common.commands import utc_now,utc_text


class CaseStorageCleanupControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.inputs=SimpleNamespace(tools={'python':'/assigned/python'},tools_archive='/assigned/tools.zip',tools_sha256='1'*64)
        self.set_case('debian')
        self.argv=['/installed/lurker','unmount','--type','auto','/owned/fixture/mnt']
        self.result={'status':'completed','retained':False,'exit':0,'protocol_valid':True,
                     'guardian':{'pid':2001,'signature':'original guardian'},'process':{'pid':2002,'signature':'original CLI'}}
        def execute(argv,cwd,environment,root,*args,**kwargs):
            root.mkdir();path=root/'observed.log';path.write_bytes(b'Private terminal output is withheld.\n')
            return self.result|{'argv':argv,'log':str(path)}
        self.native=self.enterContext(patch('lurker_lab.suites.cases.execute_terminal',side_effect=execute))

    def set_case(self, host, *, identifier='S03', operation='cli-storage', **parameters):
        recipe = {'key': key_for(host, identifier), 'id': identifier, 'host': host, 'operation': operation,
                  'assertions': [assertion('inert-control')], 'timeout_seconds': 600,
                  'cleanup': 'release-owned-storage'} | parameters
        planned = {'key': recipe['key'], 'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   'assertions': ['inert-control']}
        self.case = Case({'deadline': utc_text(utc_now() + timedelta(seconds=600))}, planned, recipe, '2'*64,
                         self.root/'results', self.root/'work')

    def test_freebsd_cleanup_preserves_the_checked_noninteractive_sudo_arguments(self):
        self.set_case('freebsd')
        self.case.status = 'FAIL'
        argv = ['/usr/local/bin/sudo', '-n', '--', '/usr/local/bin/lurker', *self.argv[1:]]
        with patch('lurker_lab.common.recipes.pkg_inputs.administrator_file', return_value=(argv[0], 'a'*64)) as sudo:
            self.close(argv)
        sudo.assert_called_once_with(argv[0])
        self.assertEqual(self.native.call_args.args[0], argv)
        self.assertEqual(self.native.call_args.kwargs['credentials'], [])

    def test_freebsd_cleanup_rejects_wrappers_interactive_sudo_and_wrong_targets(self):
        self.set_case('freebsd')
        argv = ['/usr/local/bin/sudo', '-n', '--', '/usr/local/bin/lurker', *self.argv[1:]]
        for wrong in (argv[3:], ['/caller/sudo', *argv[1:]], [argv[0], '-i', *argv[2:]],
                      argv[:3] + ['/caller/lurker'] + argv[4:], argv[:-1] + ['/dev/md0']):
            with self.subTest(argv=wrong), self.assertRaises(ValueError):
                self.close(wrong)
        with patch('lurker_lab.common.recipes.pkg_inputs.administrator_file', side_effect=ValueError('unsafe sudo')):
            with self.assertRaisesRegex(ValueError, 'unsafe sudo'):
                self.close(argv)
        self.native.assert_not_called()

    def test_dragonfly_configured_close_failure_admits_its_normal_native_unmount(self):
        self.set_case('dragonflybsd', identifier='R04')
        self.case.status = 'FAIL'
        argv = ['/usr/local/bin/sudo', '-n', '--', '/usr/local/bin/lurker', *self.argv[1:]]
        with patch('lurker_lab.common.recipes.pkg_inputs.administrator_file', return_value=(argv[0], 'a'*64)):
            for invalid in (argv[3:], argv[:4] + ['session-close', *argv[5:]], argv + ['--force']):
                with self.subTest(command=invalid), self.assertRaises(ValueError):
                    self.close(invalid)
            self.assertEqual(self.close(argv)['argv'], argv)
        self.assertEqual(self.native.call_args.kwargs['credentials'], [])

    def close(self,argv=None):
        return self.case.cleanup_private_terminal_operation('normal-close',self.argv if argv is None else argv,
                                                           self.case.work,{},self.inputs)

    def test_failure_cleanup_withholds_output_has_no_input_and_preserves_assertion_prefix(self):
        self.case.status='FAIL';original=list(self.case.steps);self.close()
        self.assertEqual(self.case.steps,original);self.assertEqual(self.case.status,'FAIL')
        self.assertEqual(self.case.cleanup,'unknown')
        kwargs=self.native.call_args.kwargs
        self.assertEqual((kwargs['prompts'],kwargs['credentials'],kwargs['withhold_output']),([],[],True))
        self.assertNotIn('storage_context',kwargs)

    def test_timeout_keeps_original_guardian_and_cli_and_prohibits_a_second_close(self):
        self.case.status='FAIL';self.result.update(status='timeout',retained=True);self.close()
        self.assertEqual({entry['pid'] for entry in self.case.retained},{2001,2002})
        with self.assertRaises(ValueError):self.close()
        self.assertEqual(self.native.call_count,1)

    def test_linux_ufs2_namespace_failure_admits_ordinary_cleanup(self):
        self.set_case('fedora', identifier='L05', operation='linux-ufs2-namespace')
        self.case.status = 'FAIL'
        self.assertEqual(self.close()['argv'], self.argv)
        self.assertEqual(self.native.call_args.kwargs['credentials'], [])

    def test_only_the_cli_handoff_admits_an_ordinary_cli_cleanup(self):
        self.set_case('debian', identifier='R06', operation='desktop-storage',
                      cleanup='release-desktop-and-owned-storage', parameters={'frontend': 'cli-desktop-cli'})
        self.case.status = 'FAIL'
        self.assertEqual(self.close()['argv'], self.argv)
        self.set_case('debian', identifier='S06', operation='desktop-storage',
                      cleanup='release-desktop-and-owned-storage', parameters={'frontend': 'desktop'})
        with self.assertRaises(ValueError):
            self.close()
        self.assertEqual(self.native.call_count, 1)

    def test_create_unlock_force_root_device_and_noncanonical_targets_cannot_enter_cleanup(self):
        for argv in ([self.argv[0],'create','/image','0.5'],[self.argv[0],'mount','--type','auto','/mnt'],
                     self.argv+['--force'],self.argv[:-1]+['/'],self.argv[:-1]+['/dev/sda'],
                     self.argv[:-1]+['/owned/../outside'],self.argv[:-1]+[None]):
            with self.assertRaises(ValueError):self.close(argv)
        self.native.assert_not_called()

    def test_netbsd_cleanup_requires_the_exact_native_sudo_and_installed_cli(self):
        self.set_case('netbsd')
        native = ['/usr/pkg/bin/sudo', '-n', '--', '/usr/pkg/bin/lurker', *self.argv[1:]]
        for invalid in (native[3:], native[:2] + ['-E'] + native[3:],
                        native[:3] + ['/other/lurker'] + native[4:]):
            with self.subTest(argv=invalid), self.assertRaises(ValueError):
                self.close(invalid)
        with patch('lurker_lab.suites.netbsd.netbsd_guard.root_path', return_value=Path(native[0])) as protect:
            self.assertEqual(self.close(native)['argv'], native)
        protect.assert_called_once_with(native[0], single=True)

    def test_blocked_case_or_wrong_operation_cannot_dispatch_cleanup(self):
        self.case.status='BLOCKED'
        with self.assertRaises(ValueError):self.close()
        self.case.status='FAIL';self.case.recipe['operation']='unrelated'
        with self.assertRaises(ValueError):self.close()
        self.native.assert_not_called()
