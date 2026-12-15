"""Candidate discovery controls; these give no installed-product credit."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_helper_create_discovery as discovery


class HelperCreateDiscoveryControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'}
        self.launcher={'pid':73,'ppid':72,'uids':[1000]*4,'boot':'original','namespaces':{},'state':'S','start_ticks':100}
        self.workflow=self.launcher|{'pid':74,'ppid':73,'uids':[0]*4,'start_ticks':101}
        self.crypto=self.workflow|{'pid':75,'ppid':74,'start_ticks':102}
        self.processes={73:self.launcher,74:self.workflow,75:self.crypto}
        self.path='/usr/lib/lurker/bin/lurker-helper';self.tool={'path':'/usr/sbin/cryptsetup','sha256':'b'*64}
        self.source={'device':2049,'inode':17,'mode':0o100600,'uid':0,'gid':0,'links':1,'bytes':536870912}
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','expected_source':None,'launcher':self.launcher,
                      'workflow':None,'phase':'format','helper_sha256':'a'*64,'previous_format':None}
        self.stage='/owned/.image.lurker-tmp-74-1-0'
        self.enterContext(patch.object(discovery,'guard_owner',return_value=self.owner))
        self.identities=self.enterContext(patch.object(discovery,'linux_process_identity',side_effect=lambda pid:self.processes[pid]))
        self.executables=self.enterContext(patch.object(discovery,'trusted_process_executable',side_effect=lambda pid,path,sha:{'path':path,'sha256':sha}))
        self.enterContext(patch.object(discovery,'linux_helper_run_role',return_value=True))
        self.ancestry=self.enterContext(patch.object(discovery,'linux_original_ancestry',side_effect=lambda original,*args:
                                                [self.crypto,self.workflow,self.launcher] if original['pid']==75 else [self.workflow,self.launcher]))
        self.fixture=self.enterContext(patch.object(discovery,'helper_create_fixture',return_value={'source_parent_identity':{'inode':17}}))
        self.enterContext(patch.object(discovery,'native_cryptsetup_tool',return_value=self.tool))
        self.candidates={self.path:[73,74],self.tool['path']:[75]}
        self.inventory=self.enterContext(patch.object(discovery,'helper_create_process_candidates',side_effect=lambda paths:self.candidates))
        self.stage_probe=self.enterContext(patch.object(discovery,'helper_create_stage_candidate',return_value=self.stage))
        self.observation={'scope':'helper-create-invocation-candidate','source':self.source,'invocation_policy_proven':True,
                          'format_completion_proven':False}
        self.policy=self.enterContext(patch.object(discovery,'observe_helper_create_invocation',return_value=self.observation))

    def test_unique_original_roles_and_stage_require_the_full_native_policy(self):
        value=discovery.discover_helper_create_invocation(self.request)
        self.assertEqual(value,self.observation)
        self.policy.assert_called_once_with(self.request|{'workflow':self.workflow,'crypto':self.crypto,'stage':self.stage})
        self.stage_probe.assert_called_once_with('/owned/image',self.workflow,{'source_parent_identity':{'inode':17}})

    def test_pending_workflow_stage_or_crypto_never_proves_absence_or_completion(self):
        self.candidates[self.path]=[73]
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request))
        self.candidates[self.path]=[73,74];self.stage_probe.return_value=None
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request))
        self.stage_probe.return_value=self.stage;self.candidates[self.tool['path']]=[]
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request));self.policy.assert_not_called()

    def test_rebound_caller_or_selected_workflow_does_not_reach_crypto_policy(self):
        self.processes[73]=self.launcher|{'start_ticks':999}
        with self.assertRaises(ValueError):discovery.discover_helper_create_invocation(self.request)
        self.executables.assert_not_called()
        self.processes[73]=self.launcher
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request|{'workflow':self.workflow|{'start_ticks':999}}))
        self.policy.assert_not_called()

    def test_growing_stage_is_not_probed_before_the_original_native_crypto_starts(self):
        self.stage_probe.side_effect=ValueError('stage is still being filled with random bytes')
        self.candidates[self.tool['path']]=[]
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request))
        self.stage_probe.assert_not_called();self.policy.assert_not_called()
        self.candidates[self.tool['path']]=[75]
        self.ancestry.side_effect=ValueError('unrelated native crypto')
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request));self.stage_probe.assert_not_called()
        self.ancestry.side_effect=lambda original,*args:[self.crypto,self.workflow,self.launcher]
        with self.assertRaises(ValueError):discovery.discover_helper_create_invocation(self.request)
        self.stage_probe.assert_called_once();self.policy.assert_not_called()

    def test_unrelated_workflow_or_crypto_cannot_select_a_stage_by_filename(self):
        self.ancestry.side_effect=ValueError('unrelated ancestry')
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request));self.stage_probe.assert_not_called()
        self.ancestry.side_effect=lambda original,*args:[self.crypto,self.launcher] if original['pid']==75 else [self.workflow,self.launcher]
        self.assertIsNone(discovery.discover_helper_create_invocation(self.request));self.policy.assert_not_called()

    def test_ambiguity_or_failed_full_policy_is_not_hidden_as_pending(self):
        self.processes[76]=self.workflow|{'pid':76,'start_ticks':103};self.candidates[self.path].append(76)
        with self.assertRaises(ValueError):discovery.discover_helper_create_invocation(self.request)
        self.policy.assert_not_called();self.candidates[self.path].remove(76)
        self.policy.side_effect=ValueError('wrong native options')
        with self.assertRaises(ValueError):discovery.discover_helper_create_invocation(self.request)
        self.policy.side_effect=None;self.candidates[self.tool['path']].append(75)
        with self.assertRaises(ValueError):discovery.discover_helper_create_invocation(self.request)

    def test_initialize_keeps_the_original_workflow_source_and_formatter_binding(self):
        original=self.crypto|{'pid':71,'start_ticks':99}
        request=self.request|{'phase':'initialize','workflow':self.workflow,'expected_source':self.source,'previous_format':original}
        self.assertEqual(discovery.discover_helper_create_invocation(request),self.observation)
        self.assertEqual(self.policy.call_args.args[0]['previous_format'],original)
        for changed in ({'workflow':None},{'expected_source':None},{'previous_format':None}):
            with self.assertRaises(ValueError):discovery.discover_helper_create_invocation(request|changed)

    def test_unknown_fields_or_roles_refuse_before_protected_fixture_reads(self):
        for changed in ({'schema':True},{'phase':'anything'},{'loop':'/dev/loop7'},{'helper_sha256':'x'},
                        {'launcher':self.launcher|{'uids':[0]*4}},{'workflow':self.workflow|{'uids':[1000]*4}}):
            with self.assertRaises(ValueError):discovery.discover_helper_create_invocation(self.request|changed)
        self.fixture.assert_not_called();self.policy.assert_not_called()


class StageDiscoveryControls(unittest.TestCase):
    def test_only_one_original_workflow_stage_in_the_original_parent_can_be_probed(self):
        with patch.object(discovery,'open_mount_directory',return_value=19),patch('os.close'),patch('os.fstat'), \
             patch.object(discovery,'mount_root_metadata',return_value={'inode':17}), \
             patch.object(discovery,'helper_create_stage') as probe,patch('os.listdir',return_value=['.image.lurker-tmp-74-1-0','unrelated']) as names:
            claim={'source_parent_identity':{'inode':17}}
            self.assertEqual(discovery.helper_create_stage_candidate('/owned/image',{'pid':74},claim),'/owned/.image.lurker-tmp-74-1-0')
            probe.assert_called_once()
            names.return_value=['.image.lurker-tmp-75-1-0'];probe.reset_mock()
            self.assertIsNone(discovery.helper_create_stage_candidate('/owned/image',{'pid':74},claim));probe.assert_not_called()
            names.return_value=['.image.lurker-tmp-74-1-0','.image.lurker-tmp-74-2-0']
            with self.assertRaises(ValueError):discovery.helper_create_stage_candidate('/owned/image',{'pid':74},claim)
            with self.assertRaises(ValueError):discovery.helper_create_stage_candidate('/owned/image',{'pid':74},{'source_parent_identity':{'inode':18}})


class FrozenDiscoveryControls(unittest.TestCase):
    def test_frozen_program_refuses_unknown_input_without_sdk_import_or_mutation(self):
        source=discovery.administrator_helper_create_discovery_source();compile(source,'<helper-create-discovery>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',cwd=directory,capture_output=True)
            self.assertEqual((result.returncode,result.stderr),(1,b''))
            self.assertEqual(json.loads(result.stdout)['error'],'native helper create discovery refused')
            self.assertEqual(list(Path(directory).iterdir()),[])


if __name__=='__main__':unittest.main()
