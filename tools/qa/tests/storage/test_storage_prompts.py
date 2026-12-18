"""Frozen cryptsetup prompt controls; mock kernel facts never supply product evidence."""

from datetime import timedelta
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.records import atomic_json
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.storage.storage_commands import LINUX_STORAGE_FILESYSTEMS, TCRYPT_STORAGE_FILESYSTEMS, storage_cli_command
from lurker_lab.suites.storage.storage_prompts import (LinuxStoragePrompts,linux_prompt_context,storage_prompt_sequence,
                                               storage_prompt_command, validate_linux_prompt_context)
from lurker_lab.suites.interfaces.terminal_protocol import terminal_prompt
from lurker_lab.suites.interfaces.terminal import execute_terminal
from lurker_lab.suites.interfaces.terminal_worker import serve


class StoragePromptControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve();self.image=str(self.root/'image');self.mountpoint=str(self.root/'mount')
        self.owner={'uid':os.getuid(),'host_id':'debian','boot':'original-boot'};self.pid=7391
        self.stage=self.root/('.image.lurker-tmp-'+str(self.pid)+'-1234567890123456789-0')
        self.make_image(self.stage)
        self.enterContext(patch('platform.system',return_value='Linux'))

    def make_image(self,path):
        descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.ftruncate(descriptor,536870912);os.close(descriptor)

    def context(self,action='create'):
        source=None if action=='create' else storage_source_record(self.stage.stat())
        return linux_prompt_context('debian',action,self.image,self.mountpoint,self.owner,source)

    def test_filesystem_request_requires_the_installed_create_proof(self):
        base = self.context()
        valid = base | {"lease_tools": {"cli_sha256": "a" * 64, "helper_sha256": "b" * 64}, "filesystem": "ufs1"}
        self.assertEqual(validate_linux_prompt_context(valid), valid)
        for malformed in (base | {"filesystem": "ufs1"}, valid | {"filesystem": "fat32"},
                          valid | {"filesystem": None}, self.context("open-write") | {"filesystem": "ufs1"}):
            with self.assertRaises(ValueError):
                validate_linux_prompt_context(malformed)

    def test_explicit_native_cipher_is_only_valid_for_protected_default_filesystem_create(self):
        profile = {'backend': 'luks1', 'cipher': 'serpent'}
        base = self.context()
        lease = {'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64}
        bound = base | {'lease_tools': lease, 'create_profile': profile}
        self.assertEqual(validate_linux_prompt_context(bound), bound)
        for changed in (base | {'create_profile': profile}, bound | {'filesystem': 'ufs1'},
                        bound | {'create_profile': profile | {'backend': 'veracrypt'}},
                        self.context('open-write') | {'lease_tools': lease, 'create_profile': profile}):
            with self.assertRaises(ValueError):
                validate_linux_prompt_context(changed)

    def test_explicit_luks1_aes_create_can_select_an_admitted_block_filesystem(self):
        lease = {'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64}
        context = self.context() | {'lease_tools': lease, 'create_profile': {'backend': 'luks1', 'cipher': 'aes'}}
        for filesystem in LINUX_STORAGE_FILESYSTEMS:
            selected = context | {'filesystem': filesystem}
            self.assertEqual(validate_linux_prompt_context(selected), selected)
        with self.assertRaises(ValueError):
            validate_linux_prompt_context(context | {'filesystem': 'fat32'})

    def test_explicit_veracrypt_create_keeps_the_private_terminal_bound_to_its_filesystem(self):
        context = self.context() | {'create_profile': {'backend': 'veracrypt', 'cipher': 'aes'}}
        for filesystem in TCRYPT_STORAGE_FILESYSTEMS:
            selected = context | {'filesystem': filesystem}
            self.assertEqual(validate_linux_prompt_context(selected), selected)
            self.assertEqual(storage_prompt_sequence(selected),
                             ['linux-veracrypt-password', 'linux-veracrypt-confirm', 'linux-initialize'])
        with self.assertRaises(ValueError):
            validate_linux_prompt_context(context | {'filesystem': 'fat32'})

    def test_native_veracrypt_cannot_select_login_user_by_default(self):
        binary = '/usr/lib/lurker/bin/lurker'
        for phase in ('write', 'append', 'verify'):
            context = self.context('open-' + phase) | {
                'open_backend': 'veracrypt', 'lease_tools': {'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64},
            }
            command = storage_prompt_command(validate_linux_prompt_context(context), binary)
            self.assertEqual(command, [binary, 'mount', '--mode', 'privileged', '--method', 'veracrypt',
                                       self.image, self.mountpoint])
        with self.assertRaises(ValueError):
            storage_cli_command('ubuntu', binary, 'create', self.image, self.mountpoint, login_user=True)

    def test_explicit_cross_mode_prompts_bind_native_profile_and_lease(self):
        binary = '/usr/lib/lurker/bin/lurker'
        tools = {'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64}
        for method in ('luks1', 'luks2', 'veracrypt'):
            profile = {'backend': 'luks' if method == 'luks2' else method, 'cipher': 'serpent'}
            create = self.context() | {'privileged_method': method, 'create_profile': profile}
            if method != 'veracrypt':
                create['lease_tools'] = tools
            opened = self.context('open-append') | {'privileged_method': method, 'lease_tools': tools}
            mode = ['--mode', 'privileged', '--method', method]
            self.assertEqual(storage_prompt_command(validate_linux_prompt_context(create), binary),
                             [binary, 'create', *mode, '--cipher', 'serpent', self.image, '--size=512MiB'])
            self.assertEqual(storage_prompt_command(validate_linux_prompt_context(opened), binary),
                             [binary, 'mount', *mode, self.image, self.mountpoint])
            for changed in (create | {'privileged_method': 'luks2' if method == 'luks1' else 'luks1'},
                            opened | {'privileged_method': 'auto'}, opened | {'open_backend': 'veracrypt'},
                            self.context('open-append') | {'privileged_method': method}):
                with self.assertRaises(ValueError):
                    validate_linux_prompt_context(changed)
            with self.assertRaises(ValueError):
                storage_prompt_command(create, '/tmp/lurker')

    def test_luks1_first_open_is_bound_at_both_terminal_dispatch_checks(self):
        base = self.context('open-write')
        lease = {'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64}
        context = base | {'lease_tools': lease, 'open_backend': 'luks1'}
        self.assertEqual(validate_linux_prompt_context(context), context)
        veracrypt = context | {'open_backend': 'veracrypt'}
        self.assertEqual(validate_linux_prompt_context(veracrypt), veracrypt)
        wrong_veracrypt = veracrypt | {'wrong_passphrase': True}
        self.assertEqual(storage_prompt_sequence(validate_linux_prompt_context(wrong_veracrypt)), ['linux-open'] * 3)
        for changed in (base | {'open_backend': 'luks1'}, context | {'open_backend': 'auto'},
                        context | {'action': 'open-append'}, base | {'open_backend': 'veracrypt'}):
            with self.assertRaises(ValueError):
                validate_linux_prompt_context(changed)

        argv = ['/usr/lib/lurker/bin/lurker', 'mount', '--method', 'luks1', self.image, self.mountpoint]
        prompts, credentials = ['linux-open'], [b'Assigned original test passphrase']
        deadline = utc_text(utc_now() + timedelta(seconds=30))
        intent = {'argv': argv, 'prompts': prompts, 'deadline': deadline,
                  'storage_context': context, 'output_policy': 'withhold'}
        terminal_args = dict(prompts=prompts, credentials=credentials, python='/usr/bin/python3',
                             tools_archive=self.root/'tools.zip', tools_sha256='c'*64,
                             storage_context=context, withhold_output=True)
        with (patch('lurker_lab.suites.interfaces.terminal.sha256_file', side_effect=InterruptedError('archive check')),
              patch('lurker_lab.suites.interfaces.terminal_worker.pty.fork', side_effect=InterruptedError('dispatch'))):
            with self.assertRaisesRegex(InterruptedError, 'archive check'):
                execute_terminal(argv, self.root, {}, self.root/'terminal', 5, deadline, **terminal_args)
            atomic_json(self.root/'intent.json', intent)
            with self.assertRaisesRegex(InterruptedError, 'dispatch'):
                serve(self.root, credentials)

            foreign = [*argv[:3], 'luks', *argv[4:]]
            with self.assertRaisesRegex(ValueError, 'exact frozen command'):
                execute_terminal(foreign, self.root, {}, self.root/'terminal', 5, deadline, **terminal_args)
            atomic_json(self.root/'intent.json', intent | {'argv': foreign})
            with self.assertRaisesRegex(ValueError, 'frozen policy'):
                serve(self.root, credentials)

    def prompt(self,path):return b'Enter passphrase for '+os.fsencode(path)+b': '

    def observe(self,path):
        source=storage_source_record(self.stage.stat());number=int(path[9:])
        return {'schema':1,'system':'Linux','boot':'original-boot','image':self.image,'source':source,'loop':path,
                'device':source['device'],'inode':source['inode'],'offset':0,'size_limit':0,'number':number,
                'readonly':False,'autoclear':True,'direct_io':False,'bytes':536870912,'block_device':os.makedev(7,number)}

    def test_create_accepts_only_its_three_native_prompts_and_rechecks_before_each_submission(self):
        matcher=LinuxStoragePrompts(self.context(),self.pid)
        self.assertEqual(matcher.prompts,['linux-format','linux-verify','linux-initialize'])
        for supplied,prompt in enumerate((self.prompt(self.stage),b'Verify passphrase: ',self.prompt(self.stage))):
            self.assertEqual(terminal_prompt(prompt,0,[],supplied,None,matcher)[0],'prompt')
            matcher.before_submit(supplied);matcher.submitted()
        self.assertEqual(terminal_prompt(self.prompt(self.stage),0,[],3,None,matcher)[0],'unexpected-credential-prompt')

    def test_unknown_stage_wrong_cli_pid_wrong_parent_or_invalid_publication_suffix_cannot_match(self):
        for path in (str(self.stage).replace('-7391-','-7392-'),str(self.stage).replace('-0','-1024'),
                     str(self.root/'.image.lurker-tmp-7391-0-0'),str(self.root/'other' /self.stage.name),
                     self.image,str(self.stage)+'-extra'):
            matcher=LinuxStoragePrompts(self.context(),self.pid)
            self.assertEqual(matcher.match(self.prompt(path),0),'storage-prompt-source-mismatch',path)

    def test_wrong_prompt_order_extra_password_or_generic_text_cannot_request_a_secret(self):
        for text in (b'Verify passphrase: ',b'Passphrase: ',b'Password: ',b'Enter passphrase for '+b'x'*4000+b': '):
            matcher=LinuxStoragePrompts(self.context(),self.pid)
            self.assertNotEqual(terminal_prompt(text,0,[],0,None,matcher)[0],'prompt')
        matcher=LinuxStoragePrompts(self.context(),self.pid)
        self.assertEqual(matcher.match(b'progress without a credential question',0),'waiting')

    def test_authorization_refusal_takes_priority_even_over_a_known_image_prompt(self):
        for prefix in (b'[sudo] ',b'doas ',b'polkit ',b'password for operator\n'):
            matcher=LinuxStoragePrompts(self.context(),self.pid)
            with patch.object(matcher,'match') as match:
                event,_=terminal_prompt(prefix+self.prompt(self.stage),0,[],0,None,matcher)
                self.assertEqual(event,'authorization-prompt');match.assert_not_called()

    def test_source_replacement_or_mode_change_between_prompt_and_send_refuses(self):
        matcher=LinuxStoragePrompts(self.context(),self.pid)
        self.assertEqual(matcher.match(self.prompt(self.stage),0),'prompt')
        self.stage.chmod(0o644)
        with self.assertRaises(ValueError):matcher.before_submit(0)
        self.stage.chmod(0o600);self.stage.rename(self.root/'original');self.make_image(self.stage)
        with self.assertRaises(ValueError):matcher.before_submit(0)

    def test_source_alias_multiple_links_and_nonprivate_stage_refuse(self):
        original=self.root/'original';self.stage.rename(original);self.stage.symlink_to(original)
        matcher=LinuxStoragePrompts(self.context(),self.pid)
        self.assertEqual(matcher.match(self.prompt(self.stage),0),'storage-prompt-source-mismatch')
        self.stage.unlink();os.link(original,self.stage)
        self.assertEqual(matcher.match(self.prompt(self.stage),0),'storage-prompt-source-mismatch')

    def test_partial_large_prompt_keeps_its_path_until_the_final_colon_arrives(self):
        parent=self.root
        for index in range(8):parent=parent/(str(index)+'x'*99);parent.mkdir()
        stage=parent/self.stage.name;self.make_image(stage)
        context=linux_prompt_context('debian','create',str(parent/'image'),self.mountpoint,self.owner)
        matcher=LinuxStoragePrompts(context,self.pid);prompt=self.prompt(stage)
        transcript=b'progress\n'+prompt[:-2]
        event,consumed=terminal_prompt(transcript,0,[],0,None,matcher)
        self.assertEqual((event,consumed),('waiting',0))
        self.assertEqual(terminal_prompt(transcript+b': ',consumed,[],0,None,matcher)[0],'prompt')

    def test_open_requires_live_exact_writable_autoclear_kernel_identity_and_rechecks_it_before_send(self):
        observer=Mock(side_effect=self.observe);matcher=LinuxStoragePrompts(self.context('open-write'),self.pid,observer)
        self.assertEqual(matcher.prompts,['linux-open'])
        self.assertEqual(matcher.match(self.prompt('/dev/loop8'),0),'prompt')
        matcher.before_submit(0);self.assertEqual(observer.call_count,2);matcher.submitted()
        self.assertEqual(matcher.match(self.prompt('/dev/loop8'),1),'unexpected-credential-prompt')

    def test_wrong_passphrase_retries_stay_on_the_same_installed_cli_loop(self):
        tools = {"cli_sha256": "a" * 64, "helper_sha256": "b" * 64}
        context = self.context("open-write") | {"lease_tools": tools, "wrong_passphrase": True}
        authority = Mock()
        authority.prove.return_value = self.observe("/dev/loop8") | {"lease": {"scope": "synthetic-control"}}
        matcher = LinuxStoragePrompts(context, self.pid, authority)
        self.assertEqual(matcher.prompts, ["linux-open"] * 3)
        for supplied in range(3):
            self.assertEqual(matcher.match(self.prompt("/dev/loop9"), supplied), "storage-prompt-source-mismatch")
            self.assertEqual(matcher.match(self.prompt("/dev/loop8"), supplied), "prompt")
            matcher.before_submit(supplied)
            matcher.submitted()
        self.assertEqual(matcher.match(self.prompt("/dev/loop8"), 3), "unexpected-credential-prompt")
        for changed in (self.context("open-write"), self.context(), self.context("open-append")):
            with self.assertRaisesRegex(ValueError, "installed explicit native open"):
                validate_linux_prompt_context(changed | {"wrong_passphrase": True})

    def test_open_rejects_foreign_boot_source_extent_node_access_and_extra_native_text(self):
        valid=self.observe('/dev/loop8')
        for change in ({'boot':'other'},{'source':valid['source']|{'inode':1}},{'inode':1},
                       {'offset':512},{'size_limit':1024},{'readonly':True},{'autoclear':False},
                       {'readonly':0},{'number':True},{'block_device':os.makedev(7,9)},
                       {'native_text':'must not become an observation'}):
            matcher=LinuxStoragePrompts(self.context('open-verify'),self.pid,lambda _:valid|change)
            self.assertEqual(matcher.match(self.prompt('/dev/loop8'),0),'storage-prompt-source-mismatch',change)
        matcher=LinuxStoragePrompts(self.context('open-append'),self.pid,lambda _:valid)
        for path in ('/dev/loop08','/dev/loop8p1',self.image):
            self.assertEqual(matcher.match(self.prompt(path),0),'storage-prompt-source-mismatch')

    def test_unknown_context_fields_wrong_identity_and_absent_native_observer_cannot_enable_a_policy(self):
        context=self.context()
        for changed in (context|{'schema':True},context|{'regex':'.*'},context|{'host':'macos'},
                        context|{'source':{}},context|{'action':'close-write'}):
            with self.assertRaises(ValueError):validate_linux_prompt_context(changed)
        with self.assertRaises(ValueError):LinuxStoragePrompts(self.context('open-write'),self.pid)
        with self.assertRaises(ValueError):LinuxStoragePrompts(context,self.pid+0.5)
        with patch('os.geteuid',return_value=0):
            with self.assertRaises(ValueError):LinuxStoragePrompts(context,self.pid)

    def test_installed_open_uses_original_pid_lease_authority_for_prompt_and_before_secret(self):
        context=self.context('open-write')|{'lease_tools':{'cli_sha256':'a'*64,'helper_sha256':'b'*64}}
        authority=Mock();authority.prove.return_value=self.observe('/dev/loop8')|{'lease':{'scope':'synthetic-control'}}
        matcher=LinuxStoragePrompts(context,self.pid,authority)
        self.assertEqual(matcher.match(self.prompt('/dev/loop8'),0),'prompt');matcher.before_submit(0)
        self.assertEqual(authority.prove.call_args_list,[unittest.mock.call('/dev/loop8',self.pid)]*2)
        authority.assert_not_called()
        with self.assertRaises(ValueError):LinuxStoragePrompts(context,self.pid,lambda _:self.observe('/dev/loop8'))
        for tools in (None,{}, {'cli_sha256':'a'*64,'helper_sha256':'bad'},{'cli_sha256':'a'*64,'helper_sha256':'b'*64,'path':'/untrusted'}):
            with self.assertRaises(ValueError):validate_linux_prompt_context(context|{'lease_tools':tools})

    def test_installed_create_rechecks_native_policy_for_each_input_and_preserves_submission_order(self):
        context=self.context()|{'lease_tools':{'cli_sha256':'a'*64,'helper_sha256':'b'*64}}
        authority=Mock();matcher=LinuxStoragePrompts(context,self.pid,authority)
        for supplied,prompt in enumerate((self.prompt(self.stage),b'Verify passphrase: ',self.prompt(self.stage))):
            self.assertEqual(matcher.match(prompt,supplied),'prompt');matcher.before_submit(supplied);matcher.submitted()
        self.assertEqual(authority.prove_stage.call_count,6)
        self.assertEqual([call.args[-1] for call in authority.prove_stage.call_args_list],[0,0,1,1,2,2])
        self.assertTrue(all(call.args[:3]==(str(self.stage),matcher.bound,self.pid) for call in authority.prove_stage.call_args_list))
        self.assertEqual(authority.stage_submitted.call_args_list,[unittest.mock.call(index) for index in range(3)])
        with self.assertRaises(ValueError):LinuxStoragePrompts(context,self.pid)

    def test_force_create_requires_the_same_existing_image_before_dispatch_and_input(self):
        image = Path(self.image)
        self.make_image(image)
        tools = {'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64}
        source = storage_source_record(image.stat())
        context = self.context() | {'lease_tools': tools, 'replace_source': source}
        for invalid in (context | {'lease_tools': None}, context | {'replace_source': source | {'links': 2}},
                        context | {'filesystem': 'ufs1'}, self.context('open-write') | {'replace_source': source}):
            with self.assertRaises(ValueError):
                validate_linux_prompt_context(invalid)
        authority = Mock()
        watcher = LinuxStoragePrompts(context, self.pid, authority)
        self.assertEqual(watcher.match(self.prompt(self.stage), 0), 'prompt')
        image.rename(self.root / 'original-held')
        self.make_image(image)
        with self.assertRaisesRegex(ValueError, 'no longer names its original private file'):
            watcher.before_submit(0)
        with self.assertRaisesRegex(ValueError, 'no longer names its original private file'):
            LinuxStoragePrompts(context, self.pid, authority)
        authority.stage_submitted.assert_not_called()

    def test_force_create_argv_matches_the_guarded_terminal_context(self):
        self.make_image(Path(self.image))
        tools = {'cli_sha256': 'a' * 64, 'helper_sha256': 'b' * 64}
        context = self.context() | {'lease_tools': tools, 'replace_source': storage_source_record(Path(self.image).stat())}
        cli = '/usr/lib/lurker/bin/lurker'
        argv = [cli, 'create', '--force', self.image, '--size=512MiB']
        self.assertEqual(storage_cli_command('debian', cli, 'create', self.image, self.mountpoint,
                                             replace_existing=True), argv)
        prompts = ['linux-format', 'linux-verify', 'linux-initialize']
        credentials = [b'Assigned original test passphrase'] * 3
        deadline = utc_text(utc_now() + timedelta(seconds=30))
        unexpected = [cli, 'create', self.image, '--size=512MiB']
        with (patch('lurker_lab.suites.interfaces.terminal.sha256_file', side_effect=InterruptedError('archive check')),
              patch('lurker_lab.suites.interfaces.terminal_worker.pty.fork', side_effect=InterruptedError('dispatch'))):
            for command, expected in ((argv, InterruptedError), (unexpected, ValueError)):
                with self.subTest(argv=command), self.assertRaises(expected):
                    execute_terminal(command, self.root, {}, self.root/'terminal', 5, deadline,
                                     prompts=prompts, credentials=credentials, python='/usr/bin/python3',
                                     tools_archive=self.root/'tools.zip', tools_sha256='c'*64,
                                     storage_context=context, withhold_output=True)
                atomic_json(self.root/'intent.json', {'argv': command, 'prompts': prompts, 'deadline': deadline,
                            'storage_context': context, 'output_policy': 'withhold'})
                with self.subTest(argv=command), self.assertRaises(expected):
                    serve(self.root, credentials)

    def test_backing_file_label_discovers_the_original_cli_lease_then_rechecks_its_fixed_loop_before_input(self):
        context=self.context('open-write')|{'lease_tools':{'cli_sha256':'a'*64,'helper_sha256':'b'*64}}
        authority=Mock();proof=self.observe('/dev/loop8')|{'lease':{'scope':'synthetic-control'}}
        authority.prove_source.return_value=proof;authority.prove.return_value=proof
        matcher=LinuxStoragePrompts(context,self.pid,authority)
        self.assertEqual(matcher.match(self.prompt(self.image),0),'prompt')
        authority.prove_source.assert_called_once_with(self.pid);authority.prove.assert_not_called()
        matcher.before_submit(0);authority.prove.assert_called_once_with('/dev/loop8',self.pid)
        self.assertEqual(matcher.loop,'/dev/loop8');authority.assert_not_called()

    def test_backing_file_label_never_admits_a_foreign_path_or_incomplete_or_changed_native_loop_proof(self):
        context=self.context('open-write')|{'lease_tools':{'cli_sha256':'a'*64,'helper_sha256':'b'*64}}
        authority=Mock();proof=self.observe('/dev/loop8')|{'lease':{'scope':'synthetic-control'}}
        matcher=LinuxStoragePrompts(context,self.pid,authority)
        for path in (self.image+'-other',str(self.stage),self.image+'/../image'):
            self.assertEqual(matcher.match(self.prompt(path),0),'storage-prompt-source-mismatch')
        authority.prove_source.assert_not_called()
        for value in (None,{},proof|{'loop':'/dev/loop8p1'},proof|{'inode':1},proof|{'readonly':True}):
            authority.prove_source.return_value=value
            self.assertEqual(matcher.match(self.prompt(self.image),0),'storage-prompt-source-mismatch')
        authority.prove_source.return_value=proof
        self.assertEqual(matcher.match(self.prompt(self.image),0),'prompt')
        authority.prove.return_value=proof|{'inode':1}
        with self.assertRaises(ValueError):matcher.before_submit(0)
