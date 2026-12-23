"""Helper invocation candidate controls; native admission boundaries are synthetic."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_helper_create_policy as policy
from lurker_lab.common.mount_paths import mount_root_metadata


class HelperCreateCandidateControls(unittest.TestCase):
    def setUp(self):
        self.owner={'uid':1000,'boot':'original'}
        self.launcher={'pid':73,'ppid':72,'uids':[1000]*4,'boot':'original','namespaces':{},'state':'S','start_ticks':100}
        self.workflow=self.launcher|{'pid':74,'ppid':73,'uids':[0]*4,'start_ticks':101}
        self.crypto=self.workflow|{'pid':75,'ppid':74,'start_ticks':102}
        self.source={'device':2049,'inode':17,'mode':0o100600,'uid':0,'gid':0,'links':1,'bytes':536870912}
        self.stage='/owned/.lurker-vault-aBcD01/container'
        self.target=self.enterContext(patch.object(policy,'vault_target',return_value='/proc/74/fd/4'))
        self.request={'schema':1,'lock':self.owner,'image':'/owned/image','stage':self.stage,'expected_source':None,
                      'launcher':self.launcher,'workflow':self.workflow,'crypto':self.crypto,'phase':'format',
                      'helper_sha256':'a'*64,'previous_format':None}
        self.arguments=[b'/usr/sbin/cryptsetup',b'-v',b'--type',b'luks2',b'-c',b'aes-xts-plain64',b'-s',b'512',
                        b'--pbkdf',b'argon2id',b'--pbkdf-memory',b'1048576',b'-i',b'5000',b'--use-urandom',
                        b'--batch-mode',b'--key-file',b'-',b'--keyfile-size',b'43',b'luksFormat',b'/proc/74/fd/4']
        self.enterContext(patch.object(policy,'guard_owner',return_value=self.owner))
        self.enterContext(patch.object(policy,'trusted_process_executable',side_effect=lambda pid,path,sha:{'path':path,'sha256':sha}))
        self.roles=self.enterContext(patch.object(policy,'linux_helper_run_role',return_value=True))
        self.ancestry=self.enterContext(patch.object(policy,'linux_original_ancestry',return_value=[self.crypto,self.workflow,self.launcher]))
        self.fixture=self.enterContext(patch.object(policy,'helper_create_fixture',return_value={'original-parent':17}))
        self.stage_probe=self.enterContext(patch.object(policy,'helper_create_stage',return_value=self.source))
        self.enterContext(patch.object(policy,'native_cryptsetup_tool',return_value={'path':'/usr/sbin/cryptsetup','sha256':'b'*64}))
        self.enterContext(patch.object(policy,'linux_process_descriptors',return_value=[]))
        self.enterContext(patch('os.open',return_value=19));self.enterContext(patch('os.close'))
        self.read=self.enterContext(patch('os.read',side_effect=lambda *args:b'\0'.join(self.arguments)+b'\0'))

    def test_candidate_proves_original_installed_roles_root_stage_and_fixed_stdin_options_only(self):
        value=policy.observe_helper_create_invocation(self.request)
        self.assertEqual(value['scope'],'helper-create-invocation-candidate')
        self.assertTrue(value['invocation_policy_proven']);self.assertFalse(value['format_completion_proven'])
        self.assertEqual(value['source'],self.source);self.assertEqual(value['source_fds'],[])
        self.assertEqual(value['policy']['credential_transport'],'stdin-option')
        self.assertNotIn(self.stage,json.dumps(value));self.assertNotIn('arguments',value)
        self.assertEqual(self.stage_probe.call_count,2)

    def test_foreign_workflow_ancestry_or_role_cannot_admit_crypto_arguments(self):
        self.ancestry.return_value=[self.crypto,self.launcher]
        with self.assertRaises(ValueError):policy.observe_helper_create_invocation(self.request)
        self.read.assert_not_called();self.stage_probe.assert_not_called()
        self.ancestry.return_value=[self.crypto,self.workflow,self.launcher];self.roles.return_value=False
        with self.assertRaises(ValueError):policy.observe_helper_create_invocation(self.request)
        self.read.assert_not_called()

    def test_original_source_cannot_be_rebound_or_accepted_after_native_options_change(self):
        with self.assertRaises(ValueError):policy.observe_helper_create_invocation(self.request|{'expected_source':self.source|{'inode':18}})
        self.read.assert_not_called()
        self.read.side_effect=[b'\0'.join(self.arguments)+b'\0',b'\0'.join(self.arguments+[b'--verify-passphrase'])+b'\0']
        with self.assertRaises(ValueError):policy.observe_helper_create_invocation(self.request)

    def test_initialization_requires_the_original_root_formatter_to_be_absent_including_zombies(self):
        self.target.return_value = '/dev/loop4'
        self.arguments=[b'/usr/sbin/cryptsetup',b'open',b'--type',b'luks2',b'--disable-external-tokens',
                         b'--key-file',b'-',b'--keyfile-size',b'43',b'/dev/loop4',b'lurker_image']
        previous=self.crypto|{'pid':71,'start_ticks':99}
        request=self.request|{'phase':'initialize','expected_source':self.source,'previous_format':previous}
        with patch.object(policy,'linux_original_process_absence',return_value={'original_absent':True}) as absence:
            value=policy.observe_helper_create_invocation(request);self.assertTrue(value['previous_format_absence']['original_absent'])
            self.assertFalse(value['format_completion_proven']);absence.assert_called_once_with(previous)
            absence.return_value={'original_absent':False}
            with self.assertRaises(ValueError):policy.observe_helper_create_invocation(request)

    def test_wrong_credential_roles_phase_or_selectors_refuse_before_source_observation(self):
        for changed in ({'schema':True},{'command':'arbitrary'},{'workflow':self.workflow|{'uids':[1000]*4}},
                        {'crypto':self.crypto|{'uids':[1000]*4}},{'previous_format':self.crypto},
                        {'phase':'initialize','previous_format':None}):
            with self.assertRaises(ValueError):policy.observe_helper_create_invocation(self.request|changed)
        self.stage_probe.assert_not_called();self.read.assert_not_called()


class HelperCreateStageControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.image = str(self.root/'image')
        self.stage = str(self.root/'.lurker-vault-aBcD01/container')
        self.claim = {'source_parent_identity': mount_root_metadata(self.root.stat())}
        self.workflow = {'pid': 74, 'uids': [0]*4}
        self.source = {'device':2049,'inode':17,'mode':0o100600,'uid':0,'gid':0,'links':1,'bytes':536870912}

    def test_stage_must_match_the_private_root_file_in_the_original_directory(self):
        with patch.object(policy, 'vault_stage', return_value=(self.stage, self.source)) as inspect:
            self.assertEqual(policy.helper_create_stage(self.image, self.stage, self.workflow, self.claim), self.source)
            inspect.assert_called_once_with(Path(self.image), 0, stage=self.stage)
            inspect.return_value = self.stage, self.source | {'gid': 1000}
            with self.assertRaises(ValueError):
                policy.helper_create_stage(self.image, self.stage, self.workflow, self.claim)

    def test_replaced_parent_source_or_already_published_image_cannot_match(self):
        claim = {'source_parent_identity': self.claim['source_parent_identity'] | {'inode': 1}}
        with patch.object(policy, 'vault_stage') as inspect:
            with self.assertRaises(ValueError):
                policy.helper_create_stage(self.image, self.stage, self.workflow, claim)
            with self.assertRaises(ValueError):
                policy.helper_create_stage(self.image, self.stage, {'uids': [1000]*4}, self.claim)
            Path(self.image).write_bytes(b'already-published')
            with self.assertRaises(ValueError):
                policy.helper_create_stage(self.image, self.stage, self.workflow, self.claim)
            inspect.assert_not_called()

    def test_fixed_fixture_namespace_rejects_arbitrary_paths_before_protected_journal_reads(self):
        for image in ('/dev/sda','/owned/image','/srv/build/lurker/protected/lab/storage-fixtures/../source/image'):
            with patch.object(policy,'root_path') as root_path,self.assertRaises(ValueError):policy.helper_create_fixture(image,{'uid':1000})
            root_path.assert_not_called()


class FrozenHelperCreatePolicyControls(unittest.TestCase):
    def test_frozen_readonly_program_refuses_unknown_input_without_sdk_imports_or_mutation(self):
        source=policy.administrator_helper_create_policy_source();compile(source,'<helper-create-policy>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','os.kill','os.fork','LOOP_CONFIGURE'):
            self.assertNotIn(forbidden,source)
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',cwd=directory,capture_output=True)
            self.assertEqual((result.returncode,result.stderr),(1,b''))
            self.assertEqual(json.loads(result.stdout)['error'],'native helper create policy refused');self.assertEqual(list(Path(directory).iterdir()),[])
