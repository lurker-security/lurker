"""Inert case protocol controls; package admission is mocked, not product qualification."""

import json
import os
from pathlib import Path
import platform
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.linux.debian_ufs2_recipe import debian_ufs2_recipe
from lurker_lab.suites.storage.storage_helper_frontend import HelperStorageFrontend
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions, storage_smoke_recipe


class StorageHelperFrontendControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        self.identity=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid(),machine='a'*64,boot='11111111-1111-1111-1111-111111111111')
        self.owner={'schema':1,'token':'b'*32,'operation':'helper-frontend-control','machine':self.identity.machine,
                    'boot':self.identity.boot,'uid':os.getuid(),'host_id':'debian'}
        self.state={'installed':{'files':{'usr/lib/lurker/bin/lurker-helper':{'executable':True,'sha256':'c'*64}}}}
        self.state['candidate']={'path':self.root/'candidate.pkg.tar.zst','files':{'payload':{'sha256':'e'*64}}}
        recipe=storage_smoke_recipe('debian','S04')
        self.case=SimpleNamespace(recipe=recipe,planned={'key':recipe['key']},steps=[],status='PASS',retained=[],
                                  work=self.root,guard=Mock(),add_evidence=Mock())
        def check(identifier,value,**details):
            expected=self.case.recipe['assertions'][len(self.case.steps)]
            self.assertEqual(identifier,expected['id'])
            self.assertEqual(json_bytes(value),json_bytes(expected['expected']))
            self.case.steps.append({'id':identifier,'observed':value})
        self.case.check=check
        def admitted(case,state):
            case.check('installed-artifact-match',True);case.check('installed-helper-admitted',True)
            return '/usr/lib/lurker/bin/lurker-helper'
        self.admission=self.enterContext(patch('lurker_lab.suites.storage.storage_helper_frontend.installed_helper',side_effect=admitted))
        self.source=self.enterContext(patch('lurker_lab.suites.storage.storage_helper_frontend.installed_package_unchanged',
                                           return_value={'bytes_match':True,'admin_owned':True}))
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.image='/srv/build/lurker/protected/lab/storage-fixtures/'+('a'*32)+'/source/image';self.mountpoint=self.image.rsplit('/source/image',1)[0]+'/mnt'
        self.original_source={'device':2049,'inode':17,'mode':0o100600,'uid':os.getuid(),'gid':os.getgid(),'links':1,'bytes':536870912}
        self.frontend=HelperStorageFrontend(self.case,SimpleNamespace(),self.identity,self.state, {'HOME':str(self.root)},owner=self.owner)
        path=self.root/'capabilities.json';path.write_text(json.dumps(recipe['parameters']['capabilities']))
        self.case.operation=Mock(return_value={'status':'completed','exit':0,'argv':['/usr/lib/lurker/bin/lurker-helper','capabilities'],
                                              'duration_ms':1,'published_log':'published','log':str(path)})
        self.case.private_json_operation=Mock(return_value={'status':'completed','exit':0,'protocol_valid':True,
                    'argv':['/usr/lib/lurker/bin/lurker-helper','run'],'duration_ms':1,'published_log':'withheld',
                    'helper_create_lifetime':{'valid':True},'helper_open_lifetime':{'valid':True},
                    'response':{'response_valid':True,'ok':True,'error_absent':True,'stderr_empty':True}})

    def complete_until(self,identifier):
        while self.case.recipe['assertions'][len(self.case.steps)]['id']!=identifier:
            step=self.case.recipe['assertions'][len(self.case.steps)]
            self.case.check(step['id'],step['expected'])

    def admit(self):
        self.complete_until('capabilities-completed');self.frontend.capabilities()

    def test_installed_helper_capabilities_are_required_before_any_private_request(self):
        with self.assertRaises(ValueError):self.frontend.command('create',self.image,self.mountpoint,b'Private-Frontend-Secret')
        with self.assertRaises(ValueError):self.frontend.capabilities()
        self.case.operation.assert_not_called();self.case.private_json_operation.assert_not_called()
        self.admit();self.assertTrue(self.frontend.admitted)

    def test_actual_helper_response_facts_are_imported_in_the_frozen_order(self):
        self.admit();secret=b'Private-Frontend-Secret'
        self.frontend.command('create',self.image,self.mountpoint,secret)
        self.assertEqual(self.case.private_json_operation.call_args.args[5]['passphrase'],secret.decode())
        self.assertEqual(self.case.private_json_operation.call_args.kwargs['helper_admission'],
                          {'schema':1,'lock':self.owner,'helper_sha256':'c'*64})
        self.assertEqual(self.case.private_json_operation.call_args.kwargs['helper_create'],{'schema':1,'image':self.image})
        self.assertEqual(self.case.steps[-1]['id'],'create-stderr-empty')
        self.assertEqual(self.frontend.next_action,1)
        self.complete_until('open-write-installed-source-match')
        self.frontend.command('open-write',self.image,self.mountpoint,secret,source=self.original_source)
        self.assertNotIn('helper_create',self.case.private_json_operation.call_args.kwargs)
        self.assertEqual(self.case.private_json_operation.call_args.kwargs['helper_open'],
            {'schema':1,'image':self.image,'source':self.original_source,'phase':0})
        self.assertEqual(self.frontend.next_action,2)

    def test_debian_ufs2_creates_with_the_cli_and_opens_with_the_installed_helper(self):
        recipe = debian_ufs2_recipe()
        self.case.recipe = recipe
        self.case.planned = {"key": recipe["key"]}
        self.case.steps.clear()
        self.complete_until("installed-helper-admitted")
        path = Path(self.case.operation.return_value["log"])
        path.write_text(json.dumps(recipe["parameters"]["capabilities"]))

        def create(action, image, mountpoint, passphrase):
            self.assertEqual((action, image, mountpoint), ("create", self.image, self.mountpoint))
            self.assertEqual(passphrase, secret)
            for assertion in storage_command_assertions("cli", "create"):
                self.case.check(assertion["id"], assertion["expected"])
            return {"status": "completed"}

        def admit_helper(case, state, *, installed_cli):
            self.assertEqual(installed_cli, "/usr/lib/lurker/bin/lurker")
            case.check("installed-helper-admitted", True)
            return "/usr/lib/lurker/bin/lurker-helper"

        creator = SimpleNamespace(case=self.case, identity=self.identity, owner=self.owner,
                                  binary="/usr/lib/lurker/bin/lurker", command=Mock(side_effect=create))
        self.admission.side_effect = admit_helper
        self.frontend = HelperStorageFrontend(self.case, SimpleNamespace(), self.identity, self.state,
                                              {"HOME": str(self.root)}, owner=self.owner, creator=creator)
        self.admit()
        secret = b"Private-Frontend-Secret"
        self.frontend.command("create", self.image, self.mountpoint, secret)
        self.case.private_json_operation.assert_not_called()
        self.complete_until("open-write-installed-source-match")
        self.frontend.command("open-write", self.image, self.mountpoint, secret, source=self.original_source)
        self.assertEqual(self.case.private_json_operation.call_args.kwargs["helper_open"]["source"], self.original_source)
        self.assertEqual(self.case.private_json_operation.call_args.args[5]["action"], "mount")

    def test_missing_native_assertions_changed_paths_and_out_of_order_actions_cannot_dispatch(self):
        self.admit();secret=b'Private-Frontend-Secret'
        self.frontend.command('create',self.image,self.mountpoint,secret)
        with self.assertRaises(ValueError):self.frontend.command('open-write',self.image,self.mountpoint,secret,source=self.original_source)
        self.complete_until('open-write-installed-source-match')
        with self.assertRaises(ValueError):self.frontend.command('open-write','/foreign/image',self.mountpoint,secret)
        with self.assertRaises(ValueError):self.frontend.command('close-write',self.image,self.mountpoint)
        self.assertEqual(self.case.private_json_operation.call_count,1)

    def test_capability_mismatch_stops_before_credential_submission(self):
        self.complete_until('capabilities-completed')
        path=Path(self.case.operation.return_value['log']);value=json.loads(path.read_text());value['protocol_version']=2
        path.write_text(json.dumps(value))
        with self.assertRaises(AssertionError):self.frontend.capabilities()
        self.assertFalse(self.frontend.admitted);self.case.private_json_operation.assert_not_called()

    def test_changed_recipe_wrong_identity_and_retained_case_refuse_commands(self):
        self.admit();self.case.retained.append({'pid':1234})
        with self.assertRaises(ValueError):self.frontend.command('create',self.image,self.mountpoint,b'Private-Frontend-Secret')
        self.case.private_json_operation.assert_not_called()
        self.case.recipe['parameters']['profile']['backend']='foreign'
        with self.assertRaises(ValueError):HelperStorageFrontend(self.case,SimpleNamespace(),self.identity,self.state, {},owner=self.owner)

    def test_changed_installed_artifact_stops_before_any_credential_submission(self):
        self.admit();self.source.return_value={'bytes_match':False,'admin_owned':True}
        with self.assertRaises(AssertionError):
            self.frontend.command('create',self.image,self.mountpoint,b'Private-Frontend-Secret')
        self.case.private_json_operation.assert_not_called()

    def test_foreign_login_identity_cannot_reuse_the_case(self):
        foreign=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid()+1)
        calls=self.admission.call_count
        with self.assertRaises(ValueError):HelperStorageFrontend(self.case,SimpleNamespace(),foreign,self.state, {},owner=self.owner)
        self.assertEqual(self.admission.call_count,calls)

    def test_foreign_original_lock_cannot_admit_or_launch_the_installed_helper(self):
        calls=self.admission.call_count
        for change in ({'boot':'22222222-2222-2222-2222-222222222222'},{'machine':'d'*64},{'uid':True}):
            with self.assertRaises(ValueError):
                HelperStorageFrontend(self.case,SimpleNamespace(),self.identity,self.state,{},owner=self.owner|change)
        self.assertEqual(self.admission.call_count,calls);self.case.private_json_operation.assert_not_called()

    def test_missing_or_invalid_installed_helper_digest_cannot_construct_input_authority(self):
        with patch('lurker_lab.suites.storage.storage_helper_frontend.installed_helper',return_value='/usr/lib/lurker/bin/lurker-helper'):
            for record in ({},{'executable':True,'sha256':'bad'},{'executable':False,'sha256':'c'*64}):
                state={'installed':{'files':{'usr/lib/lurker/bin/lurker-helper':record}}}
                with self.assertRaises(ValueError):
                    HelperStorageFrontend(self.case,SimpleNamespace(),self.identity,state,{},owner=self.owner)
        self.case.private_json_operation.assert_not_called()

    def test_failed_payload_cleanup_is_one_original_credential_free_helper_close(self):
        self.admit()
        for action in ('create','open-write'):
            self.complete_until(action+'-installed-source-match')
            self.frontend.command(action,self.image,self.mountpoint,b'Private-Frontend-Secret',
                                  **({'source':self.original_source} if action.startswith('open-') else {}))
        self.case.status='FAIL';original=list(self.case.steps)
        self.case.cleanup_private_json_operation=Mock(return_value={'exit':0})
        with patch('lurker_lab.suites.storage.storage_cleanup.installed_package_unchanged',return_value={'bytes_match':True,'admin_owned':True}):
            self.frontend.cleanup_close('write')
            with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        request=self.case.cleanup_private_json_operation.call_args.args[5]
        self.assertEqual(request,{'action':'unmount','privilege_mode':'privileged','target':self.mountpoint,
                                  'tag':None,'volume_type':'auto'})
        self.assertEqual(self.case.cleanup_private_json_operation.call_args.kwargs['helper_admission'],
                          {'schema':1,'lock':self.owner,'helper_sha256':'c'*64})
        self.assertEqual(self.case.steps,original)

    def test_retained_helper_or_previously_dispatched_close_cannot_be_replayed(self):
        self.admit();self.frontend.binding=(self.image,self.mountpoint);self.frontend.next_action=2
        self.case.cleanup_private_json_operation=Mock();self.frontend.last_dispatched='close-write'
        with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        self.frontend.last_dispatched='open-write';self.case.retained.append({'pid':1234})
        with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        self.case.cleanup_private_json_operation.assert_not_called()

    def test_missing_source_or_unproven_open_cannot_advance_the_lifecycle(self):
        self.admit();secret=b'Private-Frontend-Secret'
        self.frontend.command('create',self.image,self.mountpoint,secret)
        self.complete_until('open-write-installed-source-match')
        with self.assertRaises(ValueError):self.frontend.command('open-write',self.image,self.mountpoint,secret)
        self.assertEqual(self.case.private_json_operation.call_count,1)
        self.case.private_json_operation.return_value['helper_open_lifetime']={'valid':False}
        with self.assertRaises(AssertionError):
            self.frontend.command('open-write',self.image,self.mountpoint,secret,source=self.original_source)
        self.assertEqual(self.frontend.next_action,1)
