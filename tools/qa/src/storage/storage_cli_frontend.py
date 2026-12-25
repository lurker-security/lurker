"""Installed CLI storage commands with frozen ordering and private native prompts."""

from copy import deepcopy
import os
from pathlib import Path
import platform
import re

from lurker_lab.suites.cases import action_steps
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.packages.installed import installed_candidate
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_guard import root_path as linux_root_path
from .storage_keyfile_regression import keyfile_arguments
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_recipe import OPERATION as CGD_METADATA
from lurker_lab.suites.netbsd.netbsd_guard import root_path as netbsd_root_path
from lurker_lab.common.openbsd_guard import root_path as openbsd_root_path
from lurker_lab.suites.packages.pkg_guard import root_path as freebsd_root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from .storage_commands import STORAGE_COMMANDS, method_options, storage_cli_command
from .storage_prompts import linux_prompt_context, storage_prompt_sequence
from .storage_recipe import UFS1_FILE_CASES, storage_command_assertions,storage_case_recipe
from .storage_cleanup import cleanup_storage_close


def linux_installed_lease_tools(state,binary):
    installed=state.get('installed',{})
    if binary!='/usr/lib/lurker/bin/lurker' or installed.get('layout','linux')!='linux':
        raise ValueError('Linux CLI lease tools differ from the fixed installed package layout')
    files=installed.get('files',{});tools={}
    for role,name in (('cli','lurker'),('helper','lurker-helper')):
        record=files.get('usr/lib/lurker/bin/'+name)
        if (not isinstance(record,dict) or record.get('executable') is not True or not isinstance(record.get('sha256'),str)
                or re.fullmatch('[a-f0-9]{64}',record['sha256']) is None):
            raise ValueError('Linux CLI lease lacks its installed executable package digest')
        tools[role+'_sha256']=record['sha256']
    return tools


class CliStorageFrontend:
    def __init__(self, case, inputs, identity, state, environment, *, owner, after_reboot=False):
        if case.recipe.get('id') not in {'S03','V01','V04','V05','V06','V08','V09','V10','R01','R04','R06','R07','R08','D02','D04','D05',
                                         'L03','L05','N01','N03','N06',*UFS1_FILE_CASES}:
            raise ValueError('CLI storage requires a frozen CLI lifecycle recipe')
        parameters = case.recipe['parameters']
        profile = parameters['profile']
        reboot_case = case.recipe['id'] in {'V10', 'N06'}
        cipher = profile['cipher'] if identity.host_id == 'dragonflybsd' and case.recipe['id'] == 'V09' else None
        expected = storage_case_recipe(identity.host_id, case.recipe['id'], filesystem=parameters.get('filesystem_option'),
                                       backend=profile['backend'], credential=profile['credential'], cipher=cipher)
        if (case.status!='PASS' or case.retained or os.geteuid()==0 or os.getuid()!=identity.uid or os.geteuid()!=identity.uid
                or identity.system!=platform.system() or identity.system!=expected['parameters']['profile']['system']
                or case.planned['key']!=expected['key'] or json_bytes(case.recipe)!=json_bytes(expected)
                or not isinstance(owner,dict) or set(owner)!={'schema','token','operation','machine','boot','uid','host_id'}
                or after_reboot and (not reboot_case or identity.system not in {'Linux', 'NetBSD', 'OpenBSD', 'DragonFly'}
                                     or owner['boot']==identity.boot)
                or type(owner['schema']) is not int or owner['schema']!=1 or type(owner['uid']) is not int
                or owner['uid']!=identity.uid or owner['host_id']!=identity.host_id
                or owner['machine']!=identity.machine or (owner['boot']!=identity.boot and not reboot_case)
                or not isinstance(owner['token'],str) or re.fullmatch('[a-f0-9]{32}',owner['token']) is None
                or not isinstance(owner['operation'],str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,127}',owner['operation']) is None):
            raise ValueError('CLI storage requires its frozen assigned login-user recipe and original lock identity')
        self.case,self.inputs,self.identity,self.state=case,inputs,identity,state
        self.owner=load_json(json_bytes(owner | {'boot': identity.boot}));self.environment=dict(environment)
        self.after_reboot=owner['boot']!=identity.boot
        self.binary=installed_candidate(case,state,after_reboot=after_reboot)
        self.filesystem=expected["parameters"]["filesystem_option"]
        self.create_profile=expected["parameters"].get("create_profile")
        self.open_backend=self.create_profile['backend'] if identity.system=='Linux' and self.create_profile is not None else None
        self.lease_tools=linux_installed_lease_tools(state,self.binary) if identity.system=='Linux' else None
        self.binary_keyfile = expected['parameters']['profile']['credential'] == 'keyfile'
        self.package_state=deepcopy({name:state.get(name) for name in ('installed','candidate','package_transaction')})
        self.next_action=STORAGE_COMMANDS.index('open-verify') if after_reboot else 0
        self.binding=None;self.source_binding=None;self.last_dispatched=None

    def cleanup_close(self,phase):
        return cleanup_storage_close(self,phase,'cli')

    def command_argv(self, action, image, mountpoint, *, configured_close=True):
        argv = storage_cli_command(self.identity.host_id, self.binary, action, image, mountpoint,
                                   filesystem=self.filesystem if action == 'create' else None,
                                   create_profile=self.create_profile if action == 'create' else None,
                                   open_backend=self.open_backend if action == 'open-write' or (action.startswith('open-') and self.open_backend == 'veracrypt') else None)
        if configured_close and self.case.recipe['id'] == 'R04' and action.startswith('close-'):
            backend = self.case.recipe['parameters']['profile']['backend']
            root_path = {'Linux': linux_root_path, 'FreeBSD': freebsd_root_path,
                         'NetBSD': netbsd_root_path, 'OpenBSD': openbsd_root_path,
                         'DragonFly': freebsd_root_path}[self.identity.system]
            sudo_path = self.identity.sudo
            if self.identity.system == 'Linux':
                sudo_path = Path(sudo_path).resolve(strict=True)
            sudo = root_path(sudo_path)
            if not os.access(sudo, os.X_OK):
                raise ValueError('Configured close requires an executable administrator sudo')
            return [str(sudo), '-n', '--', self.binary, 'close', '--timeout', '30', *method_options(backend), '--', image]
        if self.identity.system in {'FreeBSD', 'DragonFly'}:
            assigned = {'FreeBSD': 'freebsd', 'DragonFly': 'dragonflybsd'}[self.identity.system]
            if self.identity.host_id != assigned or self.identity.sudo != '/usr/local/bin/sudo':
                raise ValueError('BSD CLI storage requires its assigned native sudo')
            sudo,_=administrator_file(self.identity.sudo)
            return [sudo,'-n','--',*argv]
        if self.identity.system == "NetBSD":
            if self.identity.host_id != "netbsd" or self.identity.sudo != "/usr/pkg/bin/sudo":
                raise ValueError("NetBSD CLI storage requires its assigned native sudo")
            sudo = netbsd_root_path(self.identity.sudo, single=True)
            if not configured_close and action.startswith('close-'):
                # The mount can disappear before cleanup. The image still identifies the CGD session.
                argv = [self.binary, 'close', '--method', 'cgd', '--', image]
            return [str(sudo), "-n", "--", *argv]
        if self.identity.system == 'OpenBSD':
            if self.identity.host_id != 'openbsd' or self.identity.sudo != '/usr/local/bin/sudo':
                raise ValueError('OpenBSD CLI storage requires its assigned native sudo')
            sudo = openbsd_root_path(self.identity.sudo, single=True)
            return [str(sudo), '-n', '--', *argv]
        return argv

    def command(self, action, image, mountpoint, passphrase=None, *, source=None, keyfile=None):
        self.case.guard()
        if self.case.recipe['id'] == 'D02' and action != 'create':
            raise ValueError('D02 opens and closes storage through the installed helper')
        if self.case.recipe['id'] == 'V08' and action != 'create':
            raise ValueError('V08 uses only credential-free refusal requests after creation')
        if self.case.recipe['operation'] == CGD_METADATA and action != 'create':
            raise ValueError('NetBSD CGD metadata requires the original closed CLI image')
        if (self.case.status!='PASS' or self.case.retained or self.next_action>=len(STORAGE_COMMANDS)
                or action!=STORAGE_COMMANDS[self.next_action]):
            raise ValueError('CLI storage command changed its admitted lifecycle order')
        assertions=storage_command_assertions('cli',action);offset=len(self.case.steps)
        if action_steps(self.case.recipe['assertions'][offset:offset+len(assertions)]) != action_steps(assertions):
            raise ValueError('CLI storage attempted a command before its required native assertions')
        argv=self.command_argv(action,image,mountpoint)
        paths=(image,mountpoint)
        if self.binding is not None and self.binding!=paths:raise ValueError('CLI storage changed its original fixture paths')
        closing=action.startswith('close-');linux=self.identity.system=='Linux'
        entry = self.case.recipe['id'] == 'R07' and not closing
        if closing:
            if passphrase is not None or source is not None or keyfile is not None:
                raise ValueError('normal CLI close must not carry a credential or source claim')
        elif self.binary_keyfile:
            if (self.identity.system not in {'Linux', 'FreeBSD', 'DragonFly'} or passphrase is not None or keyfile is None
                    or linux and action != 'create' and not isinstance(source, dict)):
                raise ValueError('Storage keyfile regression requires its exact private keyfile input')
            argv = keyfile_arguments(argv, self.case, action, keyfile)
        elif keyfile is not None:
            raise ValueError('CLI storage did not admit binary keyfile input')
        elif entry:
            if (type(passphrase) is not bytes or not 16 <= len(passphrase) <= 64 or passphrase.isascii()
                    or not passphrase.startswith(b' ') or not passphrase.endswith(b' ')):
                raise ValueError('DragonFly R07 requires a private UTF-8 password with spaces at both ends')
        elif (type(passphrase) is not bytes or not 16<=len(passphrase)<=64 or any(char<32 or char>126 for char in passphrase)):
            raise ValueError('CLI storage requires its private printable smoke passphrase')
        context=None
        if linux and not closing:
            if source is not None:
                if self.source_binding is not None and self.source_binding!=json_bytes(source):
                    raise ValueError('CLI storage changed its original encrypted source identity')
                self.source_binding=json_bytes(source)
            if keyfile is None:
                veracrypt_create = action == 'create' and self.open_backend == 'veracrypt'
                context=linux_prompt_context(self.identity.host_id,action,image,mountpoint,self.owner,source,
                                             lease_tools=None if veracrypt_create else self.lease_tools,
                                             filesystem=self.filesystem if action=="create" else None,
                                             create_profile=self.create_profile if action=="create" else None,
                                             open_backend=self.open_backend if action=='open-write' or (action.startswith('open-') and self.open_backend=='veracrypt') else None,
                                             after_reboot=self.after_reboot and not veracrypt_create)
                prompts=storage_prompt_sequence(context)
            else:
                prompts=[]
        else:
            if source is not None:raise ValueError('this CLI storage action does not accept a Linux loop source claim')
            prompts=[] if closing or keyfile is not None else ['Passphrase: ','Confirm passphrase: '] if action=='create' else ['Passphrase: ']
        self.binding=paths
        bound={name:self.state.get(name) for name in ('installed','candidate','package_transaction')}==self.package_state
        try:observed=installed_package_unchanged(self.state) if bound else {'bytes_match':False,'admin_owned':False}
        except (OSError,ValueError,KeyError,TypeError):observed={'bytes_match':False,'admin_owned':False}
        self.case.add_evidence(action+'-installed-source',observed)
        self.case.check(action+'-installed-source-match',observed.get('bytes_match') is True and observed.get('admin_owned') is True)
        self.case.cleanup='unknown'
        self.last_dispatched=action
        options={'storage_context':context} if context is not None else {}
        if entry:
            options['credential_mode'] = self.case.recipe['parameters']['terminal_input']
        result=self.case.private_terminal_operation(action,argv,self.case.work,self.environment,self.inputs,
                                                    prompts,[passphrase]*len(prompts),timeout_seconds=600,**options)
        self.case.check(action+'-completed',result['status']=='completed' and not self.case.retained,
                        argv=result['argv'],exit_value=result['exit'],duration_ms=result['duration_ms'],
                        log=result['published_log'],failure_reason='timeout' if result['status'] in {'timeout','observer-timeout'} else 'assertion')
        self.case.check(action+'-private-protocol-valid',result['protocol_valid'])
        self.case.check(action+'-exit',result['exit'])
        if self.case.recipe['id'] == 'R06' and action == 'close-write':
            self.next_action = STORAGE_COMMANDS.index('open-verify')
        else:
            self.next_action += 1
        return result
