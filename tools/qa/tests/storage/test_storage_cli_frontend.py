"""Frozen frontend protocol controls; mocked package admission is not product qualification."""

import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend,linux_installed_lease_tools
from lurker_lab.suites.storage.storage_commands import STORAGE_COMMANDS
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe,storage_case_recipe


class StorageCliFrontendControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name).resolve()
        self.system=self.enterContext(patch('platform.system',return_value='Linux'))
        self.admission=self.enterContext(patch('lurker_lab.suites.storage.storage_cli_frontend.installed_candidate',side_effect=self.admit))
        self.source=self.enterContext(patch('lurker_lab.suites.storage.storage_cli_frontend.installed_package_unchanged',
                                           return_value={'bytes_match':True,'admin_owned':True}))
        self.sudo=self.enterContext(patch('lurker_lab.suites.storage.storage_cli_frontend.administrator_file',
                                         return_value=('/usr/local/bin/sudo','f'*64)))
        self.netbsd_sudo = self.enterContext(patch('lurker_lab.suites.storage.storage_cli_frontend.netbsd_root_path',
                                                  return_value=Path('/usr/pkg/bin/sudo')))
        self.enterContext(patch('lurker_lab.suites.storage.storage_cli_frontend.openbsd_root_path',
                                return_value=Path('/usr/local/bin/sudo')))
        self.setup_host('debian','Linux')

    def admit(self,case,state,*,after_reboot=False):
        case.check('reboot-installed-artifact-match' if after_reboot else 'installed-artifact-match',True)
        return '/usr/lib/lurker/bin/lurker' if self.identity.system=='Linux' else '/admitted/lurker'

    def setup_host(self,host,system,identifier='S03', **profile):
        self.system.return_value=system
        self.identity=SimpleNamespace(host_id=host,system=system,uid=os.getuid(),machine='a'*64,boot='original-boot',
                                      sudo='/usr/pkg/bin/sudo' if system == 'NetBSD' else '/usr/local/bin/sudo')
        recipe=storage_case_recipe(host,identifier,**profile)
        self.case=SimpleNamespace(recipe=recipe,planned={'key':recipe['key']},steps=[],status='PASS',retained=[],
                                  work=self.root,guard=Mock(),add_evidence=Mock())
        def check(identifier,value,**details):
            step=recipe['assertions'][len(self.case.steps)]
            self.assertEqual(identifier,step['id']);self.assertEqual(json_bytes(value),json_bytes(step['expected']))
            self.case.steps.append({'id':identifier,'observed':value})
        self.case.check=check
        self.case.private_terminal_operation=Mock(return_value={'status':'completed','exit':0,'protocol_valid':True,
                         'argv':['/admitted/lurker'],'duration_ms':1,'published_log':'withheld'})
        self.owner={'schema':1,'token':'b'*32,'operation':'smoke-control','machine':self.identity.machine,
                    'boot':self.identity.boot,'uid':os.getuid(),'host_id':host}
        self.state={'installed':{'files':{'usr/lib/lurker/bin/lurker':{'executable':True,'sha256':'c'*64},
                                         'usr/lib/lurker/bin/lurker-helper':{'executable':True,'sha256':'d'*64}}}}
        self.state['candidate']={'path':self.root/'candidate.pkg.tar.zst','files':{'payload':{'sha256':'e'*64}}}
        self.frontend=CliStorageFrontend(self.case,SimpleNamespace(),self.identity,self.state,{},owner=self.owner)

    def complete_until(self,identifier):
        while self.case.recipe['assertions'][len(self.case.steps)]['id']!=identifier:
            step=self.case.recipe['assertions'][len(self.case.steps)];self.case.check(step['id'],step['expected'])

    def source_identity(self):
        return {'device':2049,'inode':73,'mode':0o100600,'uid':os.getuid(),'gid':os.getgid(),'links':1,'bytes':536870912}

    def test_linux_configured_close_checks_resolved_native_sudo(self):
        frontend = SimpleNamespace(
            identity=SimpleNamespace(host_id='ubuntu', system='Linux', sudo='/usr/bin/sudo'),
            binary='/usr/lib/lurker/bin/lurker',
            case=SimpleNamespace(recipe=storage_case_recipe('ubuntu', 'R04')),
        )
        resolved = Path('/usr/lib/cargo/bin/sudo')
        with patch('lurker_lab.suites.storage.storage_cli_frontend.Path.resolve', return_value=resolved) as resolve:
            with patch('lurker_lab.suites.storage.storage_cli_frontend.linux_root_path', return_value=resolved) as check:
                with patch('lurker_lab.suites.storage.storage_cli_frontend.os.access', return_value=True):
                    command = CliStorageFrontend.command_argv(frontend, 'close-write', '/owned/image', '/owned/mount')
        resolve.assert_called_once_with(strict=True)
        check.assert_called_once_with(resolved)
        self.assertEqual(command, [str(resolved), '-n', '--', frontend.binary, 'close', '--timeout', '30',
                                   '--method', 'luks2', '--', '/owned/image'])

    def test_sqlite_uses_the_same_real_cli_protocol_and_helper_recipe_is_refused(self):
        for host,system in (('debian','Linux'),('freebsd','FreeBSD')):
            self.setup_host(host,system,'R01')
            self.complete_until('create-installed-source-match')
            self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
            self.assertIn('create',self.case.private_terminal_operation.call_args.args[1])
            self.case.recipe=storage_smoke_recipe(host,'S04')
            calls=self.admission.call_count
            with self.assertRaises(ValueError):
                CliStorageFrontend(self.case,SimpleNamespace(),self.identity,self.state,{},owner=self.owner)
            self.assertEqual(self.admission.call_count,calls)

    def test_all_seven_commands_use_fixed_linux_prompts_original_source_and_credential_free_closes(self):
        for action in STORAGE_COMMANDS:
            self.complete_until(action+'-installed-source-match')
            closing=action.startswith('close-')
            self.frontend.command(action,'/owned/image','/protected/mount',None if closing else b'Private-CLI-Storage-Secret',
                                  source=self.source_identity() if action.startswith('open-') else None)
            call=self.case.private_terminal_operation.call_args
            if closing:
                self.assertEqual(call.args[5:7],([],[]));self.assertNotIn('storage_context',call.kwargs)
                self.assertEqual(call.args[1],[self.frontend.binary,'close','/protected/mount'])
            else:
                self.assertEqual(call.kwargs['storage_context']['lock'],self.owner)
                self.assertEqual(call.kwargs['storage_context']['source'],None if action=='create' else self.source_identity())
                self.assertEqual(call.kwargs['storage_context']['lease_tools'],{'cli_sha256':'c'*64,'helper_sha256':'d'*64})
                self.assertEqual(call.args[5],['linux-format','linux-verify','linux-initialize'] if action=='create' else ['linux-open'])
                self.assertTrue(all(value==b'Private-CLI-Storage-Secret' for value in call.args[6]))
        self.assertEqual(self.frontend.next_action,7);self.assertEqual(self.case.cleanup,'unknown')

    def test_desktop_handoff_requires_its_frozen_assertions_before_cli_verification(self):
        self.setup_host('debian', 'Linux', 'R06')
        image, mount = '/owned/image', '/protected/mount'
        credential = b'Private-CLI-Handoff-Secret'
        source = self.source_identity()
        for action, secret, identity in (('create', credential, None), ('open-write', credential, source),
                                          ('close-write', None, None)):
            self.complete_until(action + '-installed-source-match')
            self.frontend.command(action, image, mount, secret, source=identity)
        with self.assertRaisesRegex(ValueError, 'lifecycle order'):
            self.frontend.command('open-append', image, mount, credential, source=source)
        with self.assertRaisesRegex(ValueError, 'required native assertions'):
            self.frontend.command('open-verify', image, mount, credential, source=source)
        self.assertEqual(self.case.private_terminal_operation.call_count, 3)
        self.complete_until('open-verify-installed-source-match')
        with self.assertRaisesRegex(ValueError, 'original encrypted source'):
            self.frontend.command('open-verify', image, mount, credential, source=source | {'inode': 74})
        self.frontend.command('open-verify', image, mount, credential, source=source)
        self.assertEqual(self.case.private_terminal_operation.call_count, 4)

    def test_ubuntu_distribution_case_requires_its_explicit_ufs1_create_and_original_reopens(self):
        self.setup_host("ubuntu", "Linux", "D03")
        image, point = "/owned/image", "/protected/mount"
        for action in STORAGE_COMMANDS:
            self.complete_until(action + "-installed-source-match")
            closing = action.startswith("close-")
            self.frontend.command(action, image, point, None if closing else b"Private-CLI-Storage-Secret",
                                  source=self.source_identity() if action.startswith("open-") else None)
            call = self.case.private_terminal_operation.call_args
            if action == "create":
                self.assertEqual(call.args[1], [self.frontend.binary, "create", "--method", "luks2",
                                                "--filesystem", "ufs1", image, "--size=512MiB"])
                self.assertEqual(call.kwargs["storage_context"]["filesystem"], "ufs1")
            else:
                self.assertNotIn("--filesystem", call.args[1])
                self.assertNotIn("filesystem", call.kwargs.get("storage_context", {}))
        self.assertEqual(self.frontend.next_action, len(STORAGE_COMMANDS))

    def test_linux_ntfs_admits_only_explicit_create_and_phase_bound_access_checks(self):
        self.setup_host('debian', 'Linux', 'V01', filesystem='ntfs', backend='luks')
        self.complete_until('create-installed-source-match')
        self.frontend.command('create', '/owned/image', '/protected/mount', b'Private-CLI-NTFS-Secret')
        invocation = self.case.private_terminal_operation.call_args
        self.assertEqual(invocation.args[1], [self.frontend.binary, 'create', '--method', 'luks2', '--filesystem',
                                              'ntfs', '/owned/image', '--size=512MiB'])
        self.assertEqual(invocation.kwargs['storage_context']['filesystem'], 'ntfs')
        assertions = [step['id'] for step in self.case.recipe['assertions']]
        self.assertEqual(assertions[1], 'native-ntfs-ready')
        for phase in ('write', 'append', 'verify'):
            owner = assertions.index(phase + '-ntfs-owner-access')
            following = [phase + '-ntfs-unrelated-access-denied']
            if phase == 'verify':
                following.append('ntfs-feature-observations-recorded')
            following.append('close-' + phase + '-installed-source-match')
            self.assertEqual(assertions[owner + 1:owner + 1 + len(following)], following)

    def test_all_bsd_and_mac_frontends_use_only_their_declared_literal_prompts(self):
        for host,system in (('freebsd','FreeBSD'),('netbsd','NetBSD'),('openbsd','OpenBSD'),
                            ('dragonflybsd','DragonFly'),('macos','Darwin')):
            self.setup_host(host,system)
            self.complete_until('create-installed-source-match')
            self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
            call=self.case.private_terminal_operation.call_args
            self.assertEqual(call.args[5],['Passphrase: ','Confirm passphrase: ']);self.assertNotIn('storage_context',call.kwargs)
            prefix=[self.identity.sudo,'-n','--'] if system in {'FreeBSD','NetBSD','OpenBSD','DragonFly'} else []
            self.assertEqual(call.args[1],prefix+['/admitted/lurker','create','/owned/image','--size=512MiB'])

    def test_netbsd_cgd_cleanup_closes_the_original_image_once(self):
        self.setup_host('netbsd', 'NetBSD', 'V01', filesystem='exfat', backend='cgd')
        image, point = '/owned/image', '/protected/mount'
        prefix = [self.identity.sudo, '-n', '--', self.frontend.binary, 'close']
        self.assertEqual(self.frontend.command_argv('close-write', image, point), [*prefix, point])
        self.case.status = 'FAIL'
        self.frontend.binding = (image, point)
        self.frontend.next_action = STORAGE_COMMANDS.index('close-write')
        self.frontend.last_dispatched = 'open-write'
        self.case.cleanup_private_terminal_operation = Mock(return_value={'exit': 1})
        with patch('lurker_lab.suites.storage.storage_cleanup.installed_package_unchanged',
                   return_value={'bytes_match': True, 'admin_owned': True}):
            self.frontend.cleanup_close('write')
            with self.assertRaises(ValueError):
                self.frontend.cleanup_close('write')
        self.case.cleanup_private_terminal_operation.assert_called_once_with(
            'close-write', [*prefix, '--method', 'cgd', '--', image], self.case.work, {}, self.frontend.inputs)

    def test_netbsd_refuses_an_unassigned_sudo_before_dispatch(self):
        self.setup_host('netbsd', 'NetBSD')
        self.complete_until('create-installed-source-match')
        self.identity.sudo = '/caller/sudo'
        with self.assertRaisesRegex(ValueError, 'assigned native sudo'):
            self.frontend.command('create', '/owned/image', '/protected/mount', b'Private-CLI-Storage-Secret')
        self.case.private_terminal_operation.assert_not_called()
        self.netbsd_sudo.assert_not_called()

    def test_freebsd_commands_and_failure_cleanup_use_native_noninteractive_sudo(self):
        self.setup_host('freebsd','FreeBSD')
        for action in ('create','open-write'):
            self.complete_until(action+'-installed-source-match')
            self.frontend.command(action,'/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
            self.assertEqual(self.case.private_terminal_operation.call_args.args[1][:4],
                             ['/usr/local/bin/sudo','-n','--','/admitted/lurker'])
        self.case.status='FAIL';self.case.cleanup_private_terminal_operation=Mock(return_value={'exit':0})
        with patch('lurker_lab.suites.storage.storage_cleanup.installed_package_unchanged',return_value={'bytes_match':True,'admin_owned':True}):
            self.frontend.cleanup_close('write')
        self.assertEqual(self.case.cleanup_private_terminal_operation.call_args.args[1],
                         ['/usr/local/bin/sudo','-n','--','/admitted/lurker','close','/protected/mount'])
        self.assertEqual(self.sudo.call_args.args,('/usr/local/bin/sudo',))

    def test_freebsd_unsafe_or_changed_sudo_refuses_before_dispatch_or_secret_submission(self):
        self.setup_host('freebsd','FreeBSD');self.complete_until('create-installed-source-match')
        self.sudo.side_effect=ValueError('unsafe administrator executable')
        with self.assertRaises(ValueError):
            self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
        self.identity.sudo='/caller/sudo'
        with self.assertRaises(ValueError):
            self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
        self.case.private_terminal_operation.assert_not_called()

    def test_missing_native_assertions_changed_fixture_and_out_of_order_commands_refuse_dispatch(self):
        with self.assertRaises(ValueError):self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
        self.complete_until('create-installed-source-match')
        self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
        with self.assertRaises(ValueError):self.frontend.command('open-write','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret',source=self.source_identity())
        self.complete_until('open-write-installed-source-match')
        with self.assertRaises(ValueError):self.frontend.command('open-write','/foreign/image','/protected/mount',b'Private-CLI-Storage-Secret',source=self.source_identity())
        with self.assertRaises(ValueError):self.frontend.command('close-write','/owned/image','/protected/mount')
        self.assertEqual(self.case.private_terminal_operation.call_count,1)

    def test_changed_package_or_retained_case_stops_before_any_credential_submission(self):
        self.complete_until('create-installed-source-match');self.source.return_value={'bytes_match':False,'admin_owned':True}
        with self.assertRaises(AssertionError):self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
        self.case.private_terminal_operation.assert_not_called();self.case.retained.append({'pid':73})
        with self.assertRaises(ValueError):self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')

    def test_nested_candidate_mutation_cannot_change_the_original_package_snapshot(self):
        self.complete_until('create-installed-source-match')
        self.state['candidate']['files']['payload']['sha256']='f'*64
        with self.assertRaises(AssertionError):
            self.frontend.command('create','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret')
        self.case.private_terminal_operation.assert_not_called()

    def test_wrong_owner_machine_or_recipe_refuses_before_package_admission(self):
        for owner in (self.owner|{'uid':os.getuid()+1},self.owner|{'machine':'other'},self.owner|{'boot':'other'},self.owner|{'token':'bad'}):
            calls=self.admission.call_count
            with self.assertRaises(ValueError):CliStorageFrontend(self.case,SimpleNamespace(),self.identity,{}, {},owner=owner)
            self.assertEqual(self.admission.call_count,calls)
        self.case.recipe['parameters']['profile']['backend']='foreign'
        with self.assertRaises(ValueError):CliStorageFrontend(self.case,SimpleNamespace(),self.identity,{}, {},owner=self.owner)

    def test_reopen_cannot_change_original_source_identity(self):
        for action in ('create','open-write','close-write'):
            self.complete_until(action+'-installed-source-match')
            self.frontend.command(action,'/owned/image','/protected/mount',None if action.startswith('close-') else b'Private-CLI-Storage-Secret',
                                  source=self.source_identity() if action.startswith('open-') else None)
        self.complete_until('open-append-installed-source-match')
        with self.assertRaises(ValueError):self.frontend.command('open-append','/owned/image','/protected/mount',b'Private-CLI-Storage-Secret',
                                                              source=self.source_identity()|{'inode':74})
        self.assertEqual(self.case.private_terminal_operation.call_count,3)

    def test_failed_payload_can_close_only_the_original_mount_once_without_a_credential(self):
        for action in ('create','open-write'):
            self.complete_until(action+'-installed-source-match')
            self.frontend.command(action,'/owned/image','/protected/mount',b'Private-CLI-Storage-Secret',
                                  source=self.source_identity() if action.startswith('open-') else None)
        self.case.status='FAIL';original=list(self.case.steps)
        self.case.cleanup_private_terminal_operation=Mock(return_value={'exit':0})
        with patch('lurker_lab.suites.storage.storage_cleanup.installed_package_unchanged',return_value={'bytes_match':True,'admin_owned':True}):
            self.frontend.cleanup_close('write')
            with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        call=self.case.cleanup_private_terminal_operation.call_args
        self.assertEqual(call.args[1],[self.frontend.binary,'close','/protected/mount'])
        self.assertEqual(len(call.args),5);self.assertEqual(self.case.steps,original)

    def test_cleanup_cannot_replay_a_failed_normal_close_or_use_changed_package_bytes(self):
        self.frontend.binding=('/owned/image','/protected/mount');self.frontend.next_action=2
        self.frontend.last_dispatched='close-write';self.case.cleanup_private_terminal_operation=Mock()
        with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        self.frontend.last_dispatched='open-write'
        with patch('lurker_lab.suites.storage.storage_cleanup.installed_package_unchanged',return_value={'bytes_match':False,'admin_owned':True}):
            with self.assertRaises(ValueError):self.frontend.cleanup_close('write')
        self.case.cleanup_private_terminal_operation.assert_not_called()

    def test_configured_close_failure_cleanup_uses_ordinary_close(self):
        self.case.recipe['id'] = 'R04'
        self.case.status = 'FAIL'
        self.frontend.binding = ('/owned/image', '/protected/mount')
        self.frontend.next_action = 2
        self.frontend.last_dispatched = 'open-write'
        self.case.cleanup_private_terminal_operation = Mock(return_value={'exit': 0})
        with patch('lurker_lab.suites.storage.storage_cleanup.installed_package_unchanged',
                   return_value={'bytes_match': True, 'admin_owned': True}):
            self.frontend.cleanup_close('write')
        self.assertEqual(self.case.cleanup_private_terminal_operation.call_args.args[1],
                         [self.frontend.binary, 'close', '/protected/mount'])

    def test_linux_helper_package_digest_is_mandatory_before_any_command_or_secret(self):
        for record in (None,{}, {'executable':False,'sha256':'d'*64},{'executable':True,'sha256':'bad'}):
            state={'installed':{'files':dict(self.state['installed']['files'])}}
            state['installed']['files']['usr/lib/lurker/bin/lurker-helper']=record
            with self.assertRaises(ValueError):linux_installed_lease_tools(state,self.frontend.binary)
        with self.assertRaises(ValueError):linux_installed_lease_tools(self.state,'/checkout/target/lurker')
        self.case.private_terminal_operation.assert_not_called()
