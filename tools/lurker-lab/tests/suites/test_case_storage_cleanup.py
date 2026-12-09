from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case
from lurker_lab.suites.catalog import assertion,key_for
from lurker_lab.suites.commands import utc_now,utc_text


class CaseStorageCleanupControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.inputs=SimpleNamespace(tools={'python':'/assigned/python'},tools_archive='/assigned/tools.zip',tools_sha256='1'*64)
        self.case=self.make_case('debian')
        self.argv=['/installed/lurker','unmount','--type','auto','/owned/fixture/mnt']
        self.result={'status':'completed','retained':False,'exit':0,'protocol_valid':True,
                     'guardian':{'pid':2001,'signature':'original guardian'},'process':{'pid':2002,'signature':'original CLI'}}
        def execute(argv,cwd,environment,root,*args,**kwargs):
            root.mkdir();path=root/'observed.log';path.write_bytes(b'Private terminal output is withheld.\n')
            return self.result|{'argv':argv,'log':str(path)}
        self.native=self.enterContext(patch('lurker_lab.suites.cases.execute_terminal',side_effect=execute))

    def make_case(self, host):
        recipe={'key':key_for(host,'S03'),'host':host,'operation':'cli-storage','assertions':[assertion('inert-control')],
                'timeout_seconds':600,'cleanup':'release-owned-storage'}
        planned={'key':recipe['key'],'recipe_sha256':hashlib.sha256(json_bytes(recipe)).hexdigest(),'assertions':['inert-control']}
        return Case({'deadline':utc_text(utc_now()+timedelta(seconds=600))},planned,recipe,'2'*64,
                    self.root/'results',self.root/'work')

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

    def test_create_unlock_force_root_device_and_noncanonical_targets_cannot_enter_cleanup(self):
        for argv in ([self.argv[0],'create','/image','0.5'],[self.argv[0],'mount','--type','auto','/mnt'],
                     self.argv+['--force'],self.argv[:-1]+['/'],self.argv[:-1]+['/dev/sda'],
                     self.argv[:-1]+['/owned/../outside'],self.argv[:-1]+[None]):
            with self.assertRaises(ValueError):self.close(argv)
        self.native.assert_not_called()

    def test_bsd_cleanup_requires_the_exact_native_sudo_and_installed_cli(self):
        for host, root in (('freebsd', '/usr/local'), ('netbsd', '/usr/pkg')):
            self.case = self.make_case(host)
            native = [root + '/bin/sudo', '-n', '--', root + '/bin/lurker', *self.argv[1:]]
            for invalid in (native[3:], native[:2] + ['-E'] + native[3:],
                            native[:3] + ['/other/lurker'] + native[4:]):
                with self.subTest(argv=invalid), self.assertRaises(ValueError):
                    self.close(invalid)
            self.assertEqual(self.close(native)['argv'], native)

    def test_blocked_case_or_wrong_operation_cannot_dispatch_cleanup(self):
        self.case.status='BLOCKED'
        with self.assertRaises(ValueError):self.close()
        self.case.status='FAIL';self.case.recipe['operation']='unrelated'
        with self.assertRaises(ValueError):self.close()
        self.native.assert_not_called()
