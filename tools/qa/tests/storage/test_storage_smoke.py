"""Synthetic orchestration only: package, native authority and payload boundaries are mocked."""

from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case,CaseBlocked,CaseFailed
from lurker_lab.suites.planning.catalog import pilot_recipes,qualification_catalog
from lurker_lab.common.commands import utc_now,utc_text
from lurker_lab.suites.linux.linux_force_recipe import CLOSED_ASSERTIONS, OPEN_ASSERTIONS
from lurker_lab.suites.storage.mounted_sqlite import sqlite_mount_actions
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe
from lurker_lab.suites.storage.storage_smoke import linux_storage_smoke


class StorageSmokeOrchestrationControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.enterContext(patch('platform.system',return_value='Linux'))
        self.identity=SimpleNamespace(host_id='debian',system='Linux',uid=os.getuid(),machine='a'*64,boot='11111111-1111-1111-1111-111111111111')
        self.owner={'schema':1,'token':'b'*32,'operation':'orchestration-control','machine':self.identity.machine,
                    'boot':self.identity.boot,'uid':os.getuid(),'host_id':'debian'}
        self.inputs=SimpleNamespace(environment={'PATH':'/usr/bin:/bin'},tools={'python': '/assigned/python'},
                                    tools_archive='/inert/tools.zip',tools_sha256='1'*64)
        self.inventory={'valid':True,'schema':1,'mounts':[],'devices':[]};self.frontend_calls=[];self.native_calls=[];self.payload_calls=[]
        self.sqlite_identities = []
        self.bad_command=None;self.bad_chain=False;self.bad_payload=False;self.bad_created_source=False;self.bad_open_loop=False;self.retained_command=None;self.fixtures=[]
        self.enterContext(patch('lurker_lab.suites.storage.storage_smoke.storage_leaf_matches',return_value=True))
        self.enterContext(patch('lurker_lab.suites.storage.storage_smoke.capture_storage',return_value=(None,self.inventory)))
        self.enterContext(patch('lurker_lab.suites.storage.storage_smoke_cleanup.capture_storage',return_value=(None,self.inventory)))
        for module in ('storage_smoke','storage_cli_frontend','storage_helper_frontend','storage_cleanup'):
            self.enterContext(patch('lurker_lab.suites.storage.'+module+'.installed_package_unchanged',return_value={'bytes_match':True,'admin_owned':True}))
        self.enterContext(patch('lurker_lab.suites.storage.storage_cli_frontend.installed_candidate',side_effect=self.admit_cli))
        self.enterContext(patch('lurker_lab.suites.storage.storage_helper_frontend.installed_helper',side_effect=self.admit_helper))
        self.prepare=self.enterContext(patch('lurker_lab.suites.storage.storage_smoke.prepare_storage_case_inputs',side_effect=self.prepare_inputs))
        self.enterContext(patch('lurker_lab.suites.storage.storage_smoke.storage_payload_case',side_effect=self.payload))
        self.enterContext(patch('lurker_lab.suites.storage.storage_smoke.LinuxStorageFixture',side_effect=self.fixture))

    def admit_cli(self, case, state, *, after_reboot=False):
        self.assertFalse(after_reboot)
        case.check('installed-artifact-match', True)
        return '/usr/lib/lurker/bin/lurker'
    def admit_helper(self,case,state):
        self.admit_cli(case,state);case.check('installed-helper-admitted',True);return '/usr/lib/lurker/bin/lurker-helper'
    def prepare_inputs(self,case,archive):case.check('pinned-inputs-match',True);return self.root/'pinned-inputs'

    def make_case(self,identifier,*,filesystem=None,backend=None,credential=None):
        recipe=storage_case_recipe(self.identity.host_id,identifier,filesystem=filesystem,backend=backend,credential=credential)
        planned={'key':recipe['key'],'recipe_sha256':hashlib.sha256(json_bytes(recipe)).hexdigest(),
                 'assertions':[entry['id'] for entry in recipe['assertions']]}
        case_root = self.root / (identifier if credential is None else f'{identifier}-{credential}')
        case=Case({'deadline':utc_text(utc_now()+timedelta(minutes=10))},planned,recipe,'1'*64,
                  case_root/'results',case_root/'work')
        case.private_terminal_operation=lambda label,*args,**kwargs:self.command(case,label,args[0])
        case.private_json_operation=lambda label,*args,**kwargs:self.command(case,label,args[0])
        case.cleanup_private_terminal_operation=lambda label,*args,**kwargs:self.command(case,'cleanup-'+label,args[0])
        case.cleanup_private_json_operation=lambda label,*args,**kwargs:self.command(case,'cleanup-'+label,args[0])
        capability=self.root/(identifier+'-capabilities.json');capability.write_text(json.dumps(recipe['parameters'].get('capabilities',{})))
        case.operation=Mock(return_value={'status':'completed','exit':0,'argv':['/usr/lib/lurker/bin/lurker-helper','capabilities'],
                           'duration_ms':1,'published_log':'logs/inert.txt','log':str(capability)})
        return case

    def command(self,case,label,argv):
        self.frontend_calls.append(label)
        retained=label==self.retained_command
        if retained:case.retained.append({'kind':'process','pid':2001,'signature':'original child','reason':'timeout'})
        return {'status':'timeout' if retained else 'completed','retained':retained,'exit':None if retained else 1 if label==self.bad_command else 0,
                'protocol_valid':True,'argv':argv,'duration_ms':1,'published_log':'logs/inert.txt',
                'process':{'pid':2001,'signature':'original child','signature_tz':'UTC'},
                'guardian':{'pid':2002,'signature':'original guardian','signature_tz':'UTC'},
                'helper_open_lifetime':{'valid':True,'resources_unproven':False,'retirement':{
                    'source':self.fixtures[-1].claim['source'],
                    'phase':('open-write','open-append','open-verify').index(label) if label.startswith('open-') else 0,
                    'source_lease_proven':True,'mounted_source_proven':False,
                    'proof':{'loop':'/dev/loop8' if self.bad_open_loop else '/dev/loop7','autoclear':True,'readonly':False,'lease':{}}}},
                'helper_create_lifetime':{'valid':True,'resources_unproven':False,
                    'retirement':{'source':{'uid':0,'gid':0,'mode':0o100600,'links':1,'bytes':536870912,
                                            'device':2049,'inode':74 if self.bad_created_source else 73}}},
                'response':{'response_valid':True,'ok':True,'error_absent':True,'stderr_empty':True}}

    def fixture(self,case,inputs,identity,environment,owner,*,ufs2_driver_sha256=None):
        uid,gid=os.getuid(),os.getgid();source={'uid':uid,'gid':gid,'mode':0o100600,'links':1,'bytes':536870912,'device':2049,'inode':73}
        profile={'format':'luks2','cipher':'aes-xts-plain64','key_bits':512,'kdf':'argon2id',
                 'metadata_copies':2,'metadata_checksums_valid':True,'payload_bytes':520093696}
        root='/srv/build/lurker/protected/lab/storage-fixtures/'+'c'*32
        claim={'source_parent':root+'/source','source_parent_identity':{},'image':root+'/source/image',
               'mountpoint':root+'/mnt','mountpoint_identity':{},'source':None,'profile':None}
        if case.recipe['parameters']['profile']['backend']=='luks1':
            claim['luks_format']='luks1'
            profile={'format':'luks1','cipher':'aes-xts-plain64','key_bits':512,'kdf':'pbkdf2',
                     'kdf_hash':'sha512','sector_bytes':512,'keyslots':1,'payload_bytes':520093696}
        if ufs2_driver_sha256 is not None:
            claim['filesystem']={'type':'ufs2','driver_sha256':ufs2_driver_sha256}
        elif case.recipe["parameters"]["profile"]["filesystem"] in ("ext4", "xfs"):
            claim["filesystem"] = {"type": case.recipe["parameters"]["profile"]["filesystem"]}
        native=SimpleNamespace(case=case,transaction='c'*32,uncertain=False,sequence=0,state=None,claim=claim)
        def operation(action,**kwargs):
            self.native_calls.append(action);native.sequence+=1
            if action=='prepare':native.state={'status':'prepared','next_phase':0}
            elif action=='bind-source':claim.update(source=source,profile=profile);native.state={'status':'closed','next_phase':0}
            elif action.startswith('observe-open-'):
                mount={'filesystem':'btrfs','mountpoint':root+'/mnt','readonly':False,'root':{'uid':uid,'gid':gid,'mode':0o40700}}
                chain={'system':'Linux','boot':identity.boot,'image':claim['image'],'source':source,'profile':profile,'mount':mount,
                       'loop':{'loop':'/dev/loop7','autoclear':not self.bad_chain,'readonly':False},
                       'mapper':{'loop':'/dev/loop7','readonly':False,'bytes':520093696,
                                 'target':{'target':'crypt','status_payload_empty':True,'length_sectors':1015808}},
                       'btrfs':{'device_bytes':520093696}}
                if ufs2_driver_sha256 is not None:
                    mount.update(filesystem='fuse',mount_id='101')
                    chain['mapper']['path']='/dev/dm-7'
                    del chain['btrfs']
                    chain['ufs2']={
                        'filesystem':'ufs2','mount_id':'101','mapper':'/dev/dm-7',
                        'driver':{'executable':{'sha256':ufs2_driver_sha256}},
                    }
                elif claim.get("filesystem", {}).get("type") in ("ext4", "xfs"):
                    kind = claim["filesystem"]["type"]
                    mount.update(filesystem=kind, filesystem_device="253:7")
                    chain["mapper"]["device"] = "253:7"
                    del chain["btrfs"]
                    chain[kind] = {"filesystem": kind, "filesystem_id": "original-filesystem",
                                   "device": "253:7", "filesystem_bytes": 520093696}
                native.state.update(status='open',current_chain=chain)
            elif action.startswith('observe-close-'):
                native.state.update(status='closed',next_phase=native.state['next_phase']+1,
                                    release={'kernel_loops':0,'process_references':0})
                if ufs2_driver_sha256 is not None:
                    native.state['release']['ufs2_driver_terminal']=True
            elif action=='verify-closed':self.assertEqual(native.state['status'],'closed')
            elif action=='retire':native.state['status']='retired'
            else:raise AssertionError('unexpected native action')
            return {'claim':claim,'state':native.state}
        native.call=Mock(side_effect=operation)
        class Guard:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def check(self):return native.state['current_chain']['mount']
        native.mount_guard=Guard;self.fixtures.append(native);return native

    def payload(self,case,inputs,fixture,directory,phase,*,expected_profile=None):
        self.assertEqual(fixture.state['status'],'open');self.payload_calls.append(phase)
        if case.recipe['id'] == 'R01':
            self.assertIsNone(directory)
            self.sqlite_identities.append(expected_profile)
            ids = ['payload-' + phase + '-' + name for name in sqlite_mount_actions(phase)]
        else:
            ids=['namespace-'+name for name in NAMESPACE_ACTIONS] if phase=='namespace' else ['payload-'+phase+'-'+name for name in payload_actions(phase)]
        for index,identifier in enumerate(ids):case.check(identifier,not (self.bad_payload and index==4))
        if case.recipe['id'] in {'D04','L05'} and phase=='namespace':
            case.check('namespace-worker-exit',0,exit_value=0)
        case.check(('namespace-' if phase=='namespace' else 'payload-'+phase+'-')+'source-chain-stable',True)
        return {'receipt': {'profile_identity': {'database': {'inode': 17}, 'directory': {'inode': 11}}}}

    def run_case(self,case):
        state={'installed':{'files':{'usr/lib/lurker/bin/lurker':{'executable':True,'sha256':'c'*64},
                                     'usr/lib/lurker/bin/lurker-helper':{'executable':True,'sha256':'d'*64}}}}
        return linux_storage_smoke(case,self.inputs,self.identity,state,self.root/'archive',self.owner)

    def test_both_frontends_execute_the_full_frozen_order_and_all_individual_assertions(self):
        for identifier in ('S03','S04'):
            self.frontend_calls.clear();self.native_calls.clear();self.payload_calls.clear();case=self.make_case(identifier)
            self.run_case(case)
            self.assertEqual(self.frontend_calls,['create','open-write','close-write','open-append','close-append','open-verify','close-verify'])
            self.assertEqual(self.native_calls,['prepare','bind-source','observe-open-write','observe-close-write',
                 'observe-open-append','observe-close-append','observe-open-verify','observe-close-verify','verify-closed','retire'])
            self.assertEqual(self.payload_calls,['write','namespace','append','verify'])
            self.assertEqual([step['id'] for step in case.steps],[step['id'] for step in case.recipe['assertions']])
            self.assertEqual((case.status,case.cleanup),('PASS','clean'));self.assertEqual(case.retained,[])

    def test_read_only_package_configuration_blocks_before_fixture_creation(self):
        namespace = "lurker_lab.suites.linux.linux_ufs_module."
        selected = {"filename": "/lib/modules/7.3.0-test/kernel/fs/ufs/ufs.ko.zst", "sha256": "a" * 64}
        for host, identifier, adapter in (("archlinux", "D01", "arch"), ("ubuntu", "D03", "ubuntu")):
            with self.subTest(host=host):
                self.identity.host_id = self.owner["host_id"] = host
                self.identity.release = "7.3.0-test"
                case = self.make_case(identifier)
                with (patch(namespace + "read_ufs_module", return_value={"ready": True, "module": selected}),
                      patch(namespace + adapter + "_ufs_write_support", return_value={"status": "disabled"}) as probe,
                      patch("lurker_lab.suites.storage.storage_smoke.read_ufs_formatter") as formatter):
                    with self.assertRaises(CaseBlocked):
                        self.run_case(case)
                probe.assert_called_once_with(self.identity.release, selected)
                formatter.assert_not_called()
                self.assertEqual((case.status, case.reason, case.cleanup), ("BLOCKED", "setup", "not-needed"))
                self.assertFalse(self.native_calls or self.frontend_calls or case.retained)

    def test_sqlite_carries_profile_identity_across_reopens_and_releases_the_fixture(self):
        case = self.make_case('R01')
        self.run_case(case)
        self.prepare.assert_not_called()
        self.assertEqual(self.payload_calls, ['write', 'append', 'verify'])
        profile = {'database': {'inode': 17}, 'directory': {'inode': 11}}
        self.assertEqual(self.sqlite_identities, [None, profile, profile])
        self.assertEqual([step['id'] for step in case.steps], [step['id'] for step in case.recipe['assertions']])
        self.assertEqual((case.status, case.cleanup, self.native_calls[-1]), ('PASS', 'clean', 'retire'))

    def test_force_lifecycle_replaces_before_binding_and_refuses_after_writing_for_both_credentials(self):
        module = 'lurker_lab.suites.storage.storage_smoke.'
        for credential in ('passphrase', 'keyfile'):
            with self.subTest(credential=credential):
                case = self.make_case('L03', credential=credential)
                self.frontend_calls.clear()
                self.native_calls.clear()
                self.payload_calls.clear()

                def replace(current, frontend, fixture, secret, key, baseline):
                    self.assertIs(current, case)
                    self.assertEqual(self.native_calls, ['prepare'])
                    self.assertEqual(self.frontend_calls, ['create'])
                    self.assertEqual((secret is None, key is not None), (credential == 'keyfile',) * 2)
                    for name in CLOSED_ASSERTIONS[:3]:
                        current.check(name, 0 if name == 'force-closed-exit' else True)
                    return dict.fromkeys(CLOSED_ASSERTIONS[3:], True)

                def refuse(current, frontend, fixture, key, directory):
                    self.assertIs(current, case)
                    self.assertEqual(self.native_calls, ['prepare', 'bind-source', 'observe-open-write'])
                    self.assertEqual(self.payload_calls, ['write', 'namespace'])
                    self.assertEqual(key is not None, credential == 'keyfile')
                    for name in OPEN_ASSERTIONS:
                        current.check(name, True)

                with patch(module + 'replace_closed_image', side_effect=replace) as force, \
                     patch(module + 'refuse_open_replacement', side_effect=refuse) as refuse_attached:
                    self.run_case(case)
                force.assert_called_once()
                refuse_attached.assert_called_once()
                self.assertEqual([step['id'] for step in case.steps], case.planned['assertions'])
                self.assertEqual((case.status, case.cleanup, self.native_calls[-1]), ('PASS', 'clean', 'retire'))
                create = next(step for step in case.steps if step['id'] == 'create-completed')
                self.assertEqual('--key-file' in create['argv'], credential == 'keyfile')

    def test_btrfs_observations_use_the_final_reopen_before_normal_release(self):
        self.check_btrfs_lifecycle('luks')

    def test_luks1_creates_explicitly_and_reopens_through_auto_discovery(self):
        self.check_btrfs_lifecycle('luks1')

    def check_btrfs_lifecycle(self, backend):
        case = self.make_case('V01', backend=backend)
        account = SimpleNamespace(pw_uid=65534)
        module = 'lurker_lab.suites.storage.storage_smoke.'

        def access(current, fixture, unrelated, *, filesystem):
            self.assertIs(current, case)
            self.assertIs(unrelated, account)
            self.assertEqual((filesystem, fixture.state['status'], fixture.state['next_phase']),
                             ('btrfs', 'open', 2))
            current.check('reopened-btrfs-owner-access', True)
            current.check('reopened-btrfs-unrelated-access-denied', True)

        features = dict.fromkeys(('journal', 'copy-on-write', 'acl'), {'status': 'unknown'})
        with patch(module + 'unrelated_account', return_value=account), \
             patch(module + 'verify_reopened_access', side_effect=access) as access_check, \
             patch(module + 'observe_btrfs_features', return_value=features) as observe:
            self.run_case(case)
        access_check.assert_called_once()
        self.assertEqual(observe.call_args.args[1:], ({'device_bytes': 520093696}, account.pw_uid))
        self.assertEqual(self.payload_calls, ['write', 'namespace', 'append', 'verify'])
        self.assertEqual([step['id'] for step in case.steps], [step['id'] for step in case.recipe['assertions']])
        self.assertEqual((case.status, case.cleanup, self.native_calls[-1]), ('PASS', 'clean', 'retire'))
        commands = {step['id']: step['argv'] for step in case.steps if step['id'] in {
            'create-completed', 'open-write-completed', 'open-append-completed', 'open-verify-completed'}}
        if backend == 'luks1':
            self.assertEqual(commands['create-completed'][2:6], ['--method', 'luks1', '--cipher', 'aes'])
        self.assertEqual(commands['open-write-completed'][2:4], ['--method', 'luks2' if backend == 'luks' else backend])
        for phase in ('append', 'verify'):
            self.assertNotIn('--method', commands[f'open-{phase}-completed'])

    def test_wrong_luks_passphrase_case_reopens_with_its_original_passphrase(self):
        from lurker_lab.suites.linux.linux_luks_refusal_recipe import WRONG_OPEN_ASSERTIONS

        case = self.make_case("V04")
        with patch("lurker_lab.suites.storage.storage_smoke.observe_wrong_luks_passphrase") as wrong:
            def check_refusal(current, frontend, fixture, _passphrase):
                self.assertEqual(frontend.last_dispatched, "close-write")
                self.assertEqual((fixture.state["status"], fixture.state["next_phase"]), ("closed", 1))
                for name in WRONG_OPEN_ASSERTIONS:
                    current.check(name, True)
            wrong.side_effect = check_refusal
            self.run_case(case)
        wrong.assert_called_once()
        self.assertEqual(self.frontend_calls[-4:], ["open-append", "close-append", "open-verify", "close-verify"])
        self.assertEqual(self.payload_calls, ["write", "namespace", "append", "verify"])
        self.assertEqual((case.status, case.cleanup), ("PASS", "clean"))

    def test_duplicate_luks_opens_run_after_writes_and_before_the_original_close(self):
        from lurker_lab.suites.storage.storage_duplicate_recipe import DUPLICATE_ASSERTIONS

        case = self.make_case('V05')

        def check_duplicates(current, frontend, fixture, _payloads):
            self.assertEqual(frontend.last_dispatched, 'open-write')
            self.assertEqual((fixture.state['status'], fixture.state['next_phase']), ('open', 0))
            self.assertEqual(self.payload_calls, ['write', 'namespace'])
            for name in DUPLICATE_ASSERTIONS:
                current.check(name, True)

        with patch('lurker_lab.suites.storage.storage_smoke.observe_file_duplicate_opens', side_effect=check_duplicates) as check:
            self.run_case(case)
        check.assert_called_once()
        self.assertEqual(self.frontend_calls[-5:], ['close-write', 'open-append', 'close-append', 'open-verify', 'close-verify'])
        self.assertEqual((case.status, case.cleanup), ('PASS', 'clean'))

    def test_busy_luks_close_precedes_the_ordinary_close_and_reopen(self):
        from lurker_lab.suites.storage.storage_busy_recipe import BUSY_CLOSE_ASSERTIONS

        case = self.make_case('V06')

        def check_busy(current, frontend, fixture, _payloads):
            self.assertEqual(frontend.last_dispatched, 'open-write')
            self.assertEqual((fixture.state['status'], fixture.state['next_phase']), ('open', 0))
            for name in BUSY_CLOSE_ASSERTIONS:
                current.check(name, True)

        with patch('lurker_lab.suites.storage.storage_smoke.observe_busy_close', side_effect=check_busy) as check:
            self.run_case(case)
        check.assert_called_once()
        self.assertEqual(self.frontend_calls[-5:], ['close-write', 'open-append', 'close-append', 'open-verify', 'close-verify'])
        self.assertEqual((case.status, case.cleanup), ('PASS', 'clean'))

    def test_ext4_checks_payload_and_access_on_the_original_mounted_device(self):
        self.check_native_filesystem("ext4")

    def test_xfs_checks_payload_and_access_on_the_original_mounted_device(self):
        self.check_native_filesystem("xfs")

    def test_luks1_ext4_checks_payload_and_access_on_the_original_mounted_device(self):
        self.check_native_filesystem("ext4", "luks1")

    def test_luks1_xfs_checks_payload_and_access_on_the_original_mounted_device(self):
        self.check_native_filesystem("xfs", "luks1")

    def check_native_filesystem(self, selected_filesystem, backend="luks"):
        case = self.make_case("V01", filesystem=selected_filesystem, backend=backend)
        account = SimpleNamespace(pw_uid=65534)
        module = "lurker_lab.suites.storage.storage_smoke."

        def access(current, fixture, unrelated, *, filesystem):
            self.assertEqual((filesystem, unrelated, fixture.state["next_phase"]), (selected_filesystem, account, 2))
            current.check(f"reopened-{filesystem}-owner-access", True)
            current.check(f"reopened-{filesystem}-unrelated-access-denied", True)

        features = {"journal": {}, "acl": {}, "copy-on-write": {}}
        with (patch(module + "unrelated_account", return_value=account),
              patch(module + "verify_reopened_access", side_effect=access),
              patch(module + f"observe_{selected_filesystem}_features", return_value=features) as observed):
            self.run_case(case)
        observed.assert_called_once()
        self.assertEqual(observed.call_args.args[1]["device"], "253:7")
        command = next(step["argv"] for step in case.steps if step["id"] == "create-completed")
        self.assertEqual(command[command.index("--filesystem") + 1], selected_filesystem)
        self.assertEqual(command[command.index("--method") + 1], "luks2" if backend == "luks" else backend)
        opened = next(step["argv"] for step in case.steps if step["id"] == "open-write-completed")
        self.assertEqual(opened[opened.index("--method") + 1], "luks2" if backend == "luks" else backend)
        self.assertNotIn("--filesystem", opened)
        self.assertEqual(self.payload_calls, ["write", "namespace", "append", "verify"])
        self.assertEqual((case.status, case.cleanup, self.native_calls[-1]), ("PASS", "clean", "retire"))

    def test_sqlite_without_a_runtime_blocks_before_creating_a_fixture(self):
        case = self.make_case('R01')
        case.operation.return_value['exit'] = 1
        with self.assertRaises(CaseBlocked):
            self.run_case(case)
        self.assertEqual(self.frontend_calls, [])
        self.assertEqual(self.native_calls, [])
        self.assertEqual(case.status, 'BLOCKED')

    def test_fedora_requires_the_verified_rpm_driver_and_formatter_before_creating_storage(self):
        self.owner['host_id']=self.identity.host_id='fedora'
        case=self.make_case('D04')
        module='lurker_lab.suites.storage.storage_smoke.'

        def admit(current, inputs, identity, state):
            current.check('installed-rpm-match',True)
            current.check('corrected-ufs2-driver-match',True)
            return 'a'*64

        with patch(module+'admit_fedora_ufs2', side_effect=admit), \
             patch(module+'read_ufs_formatter',return_value={'ready':False,'problem':'makefs not installed'}):
            with self.assertRaises(CaseBlocked):
                self.run_case(case)
        self.assertEqual([step['id'] for step in case.steps],
                         ['installed-artifact-match','installed-rpm-match','corrected-ufs2-driver-match'])
        self.assertEqual(self.native_calls,[])
        self.assertEqual(self.frontend_calls,[])

    def test_debian_blocks_without_the_ufs2_formatter_before_creating_storage(self):
        case = self.make_case("D02")
        module = "lurker_lab.suites.storage.storage_smoke."

        def admit(current, inputs, identity, state):
            current.check("installed-deb-match", True)
            current.check("corrected-ufs2-driver-match", True)
            return "a" * 64

        with (patch(module + "admit_debian_ufs2", side_effect=admit),
              patch(module + "read_ufs_formatter", return_value={"ready": False, "problem": "makefs not installed"})):
            with self.assertRaises(CaseBlocked):
                self.run_case(case)
        self.assertEqual([step["id"] for step in case.steps],
                         ["installed-artifact-match", "installed-deb-match", "corrected-ufs2-driver-match"])
        self.assertEqual(self.native_calls, [])
        self.assertEqual(self.frontend_calls, [])
    def test_fedora_distribution_runs_namespace_and_releases_the_same_ufs2_fixture(self):
        self.owner['host_id']=self.identity.host_id='fedora'
        case=self.make_case('D04')
        module='lurker_lab.suites.storage.storage_smoke.'

        def admit(current, inputs, identity, state):
            current.check('installed-rpm-match',True)
            current.check('corrected-ufs2-driver-match',True)
            return 'a'*64

        with patch(module+'admit_fedora_ufs2', side_effect=admit), \
             patch(module+'read_ufs_formatter',return_value={'ready':True}):
            self.run_case(case)
        self.assertEqual([step['id'] for step in case.steps],[step['id'] for step in case.recipe['assertions']])
        self.assertEqual(self.fixtures[-1].claim['filesystem'],{'type':'ufs2','driver_sha256':'a'*64})
        self.assertEqual(self.payload_calls,['write','namespace','append','verify'])
        self.assertEqual((case.status,case.cleanup,self.native_calls[-1]),('PASS','clean','retire'))

    def test_l05_records_each_released_driver_after_the_ufs2_namespace_and_payload(self):
        case = self.make_case("L05")
        module = "lurker_lab.suites.storage.storage_smoke."

        def admit(current, inputs):
            current.check("corrected-ufs2-driver-match", True)
            return "a" * 64

        with (patch(module+"admit_corrected_ufs2_driver", side_effect=admit),
              patch(module+"read_ufs_formatter", return_value={"ready": True})):
            self.run_case(case)
        self.assertEqual([step["id"] for step in case.steps], case.planned["assertions"])
        self.assertEqual(self.payload_calls, ["write", "namespace", "append", "verify"])
        terminal = [step["id"] for step in case.steps if step["id"].endswith("-ufs2-driver-terminal")]
        self.assertEqual(terminal, [f"close-{phase}-ufs2-driver-terminal" for phase in ("write", "append", "verify")])
        self.assertEqual((case.status, case.cleanup, self.native_calls[-1]), ("PASS", "clean", "retire"))

    def test_payload_failure_keeps_its_first_assertion_and_uses_one_ordinary_close(self):
        case=self.make_case('S03');self.bad_payload=True
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'payload-write-write-transformer-pdf')
        self.assertEqual(self.frontend_calls,['create','open-write','cleanup-close-write'])
        self.assertEqual(self.native_calls[-2:],['observe-close-write','retire']);self.assertEqual(case.cleanup,'clean')

    def test_a_different_published_inode_cannot_replace_the_original_observed_helper_stage(self):
        case=self.make_case('S04');self.bad_created_source=True
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'created-source-owned');self.assertEqual(self.frontend_calls,['create'])
        self.assertEqual(self.payload_calls,[])

    def test_failed_normal_close_is_not_replayed_and_keeps_fixture_ownership(self):
        case=self.make_case('S04');self.bad_command='close-write'
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'close-write-exit');self.assertEqual(case.cleanup,'retained')
        self.assertEqual(self.frontend_calls,['create','open-write','close-write'])
        self.assertNotIn('observe-close-write',self.native_calls);self.assertTrue(case.retained)

    def test_timed_out_create_prevents_all_replacement_and_cleanup_commands(self):
        case=self.make_case('S03');self.retained_command='create'
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual((case.status,case.reason,case.cleanup),('FAIL','timeout','retained'))
        self.assertEqual(self.frontend_calls,['create']);self.assertEqual(self.native_calls,['prepare'])

    def test_foreign_or_unowned_loop_stops_before_payload_and_preserves_the_first_source_failure(self):
        case=self.make_case('S03');self.bad_chain=True
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'open-write-source-chain-match');self.assertEqual(self.payload_calls,[])
        self.assertEqual(self.frontend_calls,['create','open-write','cleanup-close-write'])

    def test_missing_pinned_input_blocks_before_native_preparation_or_product_dispatch(self):
        case=self.make_case('S03');self.prepare.side_effect=lambda case,archive:case.block('setup',{'missing':['ethereum.pdf']})
        with self.assertRaises(CaseBlocked):self.run_case(case)
        self.assertEqual(self.fixtures,[]);self.assertEqual(self.frontend_calls,[])

    def test_a_different_helper_lease_loop_cannot_satisfy_the_mounted_source_chain(self):
        case=self.make_case('S04');self.bad_open_loop=True
        with self.assertRaises(CaseFailed):self.run_case(case)
        self.assertEqual(case.steps[-1]['id'],'open-write-source-chain-match');self.assertEqual(self.payload_calls,[])
        self.assertEqual(self.frontend_calls,['create','open-write','cleanup-close-write'])

    def test_both_linux_frontends_keep_their_frozen_full_qualification_recipes(self):
        self.assertIn('cli-storage',supported_operations('debian'));self.assertIn('helper-storage',supported_operations('debian'))
        self.assertEqual(len(pilot_recipes('debian','1'*64)),8)
        catalog, rows = qualification_catalog()
        for identifier in ('S03', 'S04'):
            recipe = storage_case_recipe('debian', identifier)
            [row] = [row for row in rows if row['key'] == recipe['key']]
            self.assertEqual(catalog['recipes'][row['recipe_sha256']], recipe)
