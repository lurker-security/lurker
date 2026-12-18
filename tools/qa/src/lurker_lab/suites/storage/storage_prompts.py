"""Fixed Linux cryptsetup prompts, bound to the original staged image or kernel loop."""

import os
from pathlib import Path
import re

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from .storage_commands import (LINUX_STORAGE_FILESYSTEMS, TCRYPT_STORAGE_FILESYSTEMS, linux_explicit_create_profile,
                               linux_veracrypt_create_cipher, storage_cli_command, storage_paths)


VERACRYPT_ENTRY = (b'Enter password:', b'Re-enter password:')


def storage_prompt_sequence(context):
    if context["action"] == "create":
        if context.get('create_profile', {}).get('backend') == 'veracrypt':
            return ['linux-veracrypt-password', 'linux-veracrypt-confirm', 'linux-initialize']
        return ["linux-format", "linux-verify", "linux-initialize"]
    return ["linux-open"] * (3 if context.get("wrong_passphrase") else 1)


def private_image_record(value, uid):
    return (isinstance(value, dict) and set(value) == {'device', 'inode', 'mode', 'uid', 'gid', 'links', 'bytes'}
            and all(type(item) is int and item >= 0 for item in value.values())
            and value['device'] > 0 and value['inode'] > 0 and value['uid'] == uid
            and value['mode'] == 0o100600 and value['links'] == 1 and value['bytes'] == 536870912)


def linux_prompt_context(host, action, image, mountpoint, owner, source=None, *, lease_tools=None, filesystem=None,
                         wrong_passphrase=False, create_profile=None, open_backend=None, replace_source=None,
                         after_reboot=False, privileged_method=None):
    storage_paths(image,mountpoint)
    if (host not in LINUX or action not in {'create','open-write','open-append','open-verify'}
            or not isinstance(owner,dict) or owner.get('host_id')!=host or type(owner.get('uid')) is not int
            or owner['uid']<=0 or (action=='create')!=(source is None)):
        raise ValueError('Linux storage prompt context requires its assigned action, owner and source')
    if source is not None and not private_image_record(source, owner['uid']):
        raise ValueError('Linux storage prompt context requires its private smoke image identity')
    if lease_tools is not None:
        if (not isinstance(lease_tools,dict) or set(lease_tools)!={'cli_sha256','helper_sha256'}
                or any(not isinstance(value,str) or re.fullmatch('[a-f0-9]{64}',value) is None for value in lease_tools.values())):
            raise ValueError('Linux lease tools require the admitted fixed CLI and helper digests')
    veracrypt = isinstance(create_profile, dict) and create_profile.get('backend') == 'veracrypt'
    if filesystem is not None and (action != "create" or filesystem not in LINUX_STORAGE_FILESYSTEMS
                                   or (lease_tools is None and not veracrypt)):
        raise ValueError("Linux filesystem selection requires the installed create command and proof")
    if (type(wrong_passphrase) is not bool
            or wrong_passphrase and (action != "open-write" or lease_tools is None)):
        raise ValueError("wrong-passphrase retries require the installed explicit native open")
    if type(after_reboot) is not bool or after_reboot and lease_tools is None:
        raise ValueError('confirmed reboot prompt authority requires the installed executable digests')
    if create_profile is not None:
        if veracrypt:
            if (action != 'create' or lease_tools is not None
                    or filesystem is not None and filesystem not in TCRYPT_STORAGE_FILESYSTEMS):
                raise ValueError('Linux VeraCrypt prompts require the fixed closed file create command')
            linux_veracrypt_create_cipher(create_profile)
        else:
            if action != 'create' or lease_tools is None:
                raise ValueError('explicit Linux LUKS prompts require the installed create command and lease proof')
            linux_explicit_create_profile(create_profile, filesystem)
    if open_backend is not None and ((action != 'open-write' and not (action.startswith('open-') and open_backend == 'veracrypt')) or open_backend not in ('luks1', 'veracrypt') or lease_tools is None):
        raise ValueError('explicit native open prompts require the first installed open and its lease proof')
    if replace_source is not None and (action != 'create' or lease_tools is None or filesystem is not None
                                       or create_profile is not None or not private_image_record(replace_source, owner['uid'])):
        raise ValueError('Linux replacement prompts require the original private file and the default create proof')
    if privileged_method is not None:
        if (privileged_method not in ('luks1', 'luks2', 'veracrypt') or open_backend is not None
                or filesystem is not None or wrong_passphrase or replace_source is not None or after_reboot
                or action != 'create' and lease_tools is None
                or action == 'create' and (create_profile is None or create_profile['backend'] !=
                                            ('luks' if privileged_method == 'luks2' else privileged_method))):
            raise ValueError('Explicit privileged prompts require an installed L02 method and matching profile')
    return load_json(json_bytes({'schema':1,'host':host,'action':action,'image':image,'mountpoint':mountpoint,
                                 **({'privileged_method': privileged_method} if privileged_method is not None else {}),
                                 'lock':owner,'source':source,**({'lease_tools':lease_tools} if lease_tools is not None else {}),
                                 **({"filesystem": filesystem} if filesystem is not None else {}),
                                 **({'create_profile': create_profile} if create_profile is not None else {}),
                                 **({'open_backend': open_backend} if open_backend is not None else {}),
                                 **({'replace_source': replace_source} if replace_source is not None else {}),
                                 **({'after_reboot': True} if after_reboot else {}),
                                 **({"wrong_passphrase": True} if wrong_passphrase else {})}))


def validate_linux_prompt_context(context):
    required={'schema','host','action','image','mountpoint','lock','source'}
    optional = {"lease_tools", "filesystem", "wrong_passphrase", 'create_profile', 'open_backend', 'replace_source',
                'after_reboot', 'privileged_method'}
    if (not isinstance(context,dict) or not required <= set(context) <= required | optional
            or any(key in context and context[key] is None for key in optional)
            or ("wrong_passphrase" in context and context["wrong_passphrase"] is not True)
            or ('after_reboot' in context and context['after_reboot'] is not True)
            or type(context['schema']) is not int or context['schema']!=1):
        raise ValueError('unknown Linux storage prompt context schema')
    return linux_prompt_context(context['host'],context['action'],context['image'],context['mountpoint'],
                                context['lock'],context['source'],lease_tools=context.get('lease_tools'),
                                filesystem=context.get("filesystem"), wrong_passphrase=context.get("wrong_passphrase", False),
                                create_profile=context.get('create_profile'), open_backend=context.get('open_backend'),
                                replace_source=context.get('replace_source'), after_reboot=context.get('after_reboot', False),
                                privileged_method=context.get('privileged_method'))


def storage_prompt_command(context, binary):
    """Bind both terminal boundaries to one command, including explicit L02 authority."""
    method = context.get('privileged_method')
    if method is not None:
        if binary != '/usr/lib/lurker/bin/lurker':
            raise ValueError('L02 requires the installed CLI')
        if context['action'] != 'create':
            return [binary, 'mount', '--mode', 'privileged', '--method', method,
                    context['image'], context['mountpoint']]
    argv = storage_cli_command(context['host'], binary, context['action'], context['image'], context['mountpoint'],
                               filesystem=context.get('filesystem'), create_profile=context.get('create_profile'),
                               open_backend=context.get('open_backend'), replace_existing='replace_source' in context)
    if method is not None and method != 'veracrypt':
        argv[2:2] = ['--mode', 'privileged']
    return argv


class LinuxStoragePrompts:
    lookbehind=8192

    def __init__(self, context, pid, observe_loop=None):
        import platform
        self.context=validate_linux_prompt_context(context)
        if (platform.system()!='Linux' or os.geteuid()==0 or os.getuid()!=os.geteuid()
                or os.getuid()!=self.context['lock']['uid'] or type(pid) is not int or pid<=0
                or (self.context['action']!='create' and not callable(observe_loop))
                or (self.context['action']=='create' and 'lease_tools' in self.context and not callable(getattr(observe_loop,'prove_stage',None)))
                or (self.context['action']!='create' and 'lease_tools' in self.context and not callable(getattr(observe_loop,'prove',None)))):
            raise ValueError('Linux storage prompts require their original native login-user command')
        self.pid,self.observe_loop=pid,observe_loop
        self.staged=None;self.bound=None;self.loop=None;self.next_prompt=0
        self.prompts=storage_prompt_sequence(self.context)
        self.veracrypt = self.context.get('create_profile', {}).get('backend') == 'veracrypt'
        self.replacement = self.context.get('replace_source')
        if self.replacement is not None:
            parent = open_mount_directory(str(Path(self.context['image']).parent))
            try:
                self.check_replacement(parent)
            finally:
                os.close(parent)

    def check_replacement(self, parent):
        name = Path(self.context['image']).name
        if storage_source_record(os.stat(name, dir_fd=parent, follow_symlinks=False)) != self.replacement:
            raise ValueError('force create destination no longer names its original private file')

    def _stage(self, path):
        if self.staged is None:
            image=Path(self.context['image']);prefix='.'+image.name+'.lurker-tmp-'+str(self.pid)+'-'
            if (Path(path).parent!=image.parent or str(Path(path))!=path
                    or not Path(path).name.startswith(prefix)):
                raise ValueError('cryptsetup stage differs from the original CLI source and PID')
            suffix=Path(path).name[len(prefix):]
            match=re.fullmatch(r'([1-9][0-9]{0,29})-(0|[1-9][0-9]{0,3})',suffix)
            if match is None or int(match[2])>=1024:
                raise ValueError('cryptsetup stage has a different publication identity')
        elif path!=self.staged:
            raise ValueError('cryptsetup changed its original stage path')
        parent=open_mount_directory(str(Path(path).parent))
        try:
            if self.replacement is not None:
                self.check_replacement(parent)
            descriptor=os.open(Path(path).name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            try:
                before=os.fstat(descriptor);record=storage_source_record(before)
                if (record['mode']!=0o100600 or record['links']!=1 or record['uid']!=os.getuid()
                        or record['bytes']!=536870912 or (self.bound is not None and record!=self.bound)):
                    raise ValueError('cryptsetup stage no longer has its original private source identity')
                current=os.stat(Path(path).name,dir_fd=parent,follow_symlinks=False)
                stable=lambda info:(storage_source_record(info),info.st_mtime_ns,info.st_ctime_ns)
                if stable(before)!=stable(current) or stable(before)!=stable(os.fstat(descriptor)):
                    raise ValueError('cryptsetup stage changed during source admission')
            finally:os.close(descriptor)
        finally:os.close(parent)
        self.staged,self.bound=path,record

    def _loop(self, path):
        leased='lease_tools' in self.context
        value=None
        if leased and path==self.context['image']:
            if not callable(getattr(self.observe_loop,'prove_source',None)):
                raise ValueError('backing-file prompt requires installed CLI source discovery')
            value=self.observe_loop.prove_source(self.pid)
            path=value.get('loop') if isinstance(value,dict) else None
        if not isinstance(path,str):raise ValueError('cryptsetup source has no exact whole loop device')
        if re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})',path) is None or (self.loop is not None and self.loop!=path):
            raise ValueError('cryptsetup changed its original whole loop device')
        if value is None:value=self.observe_loop.prove(path,self.pid) if leased else self.observe_loop(path)
        source=self.context['source']
        required={'schema','system','boot','image','source','loop','device','inode','offset','size_limit','number',
                  'readonly','autoclear','direct_io','bytes','block_device'}
        if leased:required.add('lease')
        if (not isinstance(value,dict) or set(value)!=required or type(value['schema']) is not int or value['schema']!=1
                or value['system']!='Linux' or value['boot']!=self.context['lock'].get('boot')
                or value['image']!=self.context['image'] or json_bytes(value['source'])!=json_bytes(source) or value['loop']!=path
                or any(type(value[name]) is not int for name in ('device','inode','offset','size_limit','number','bytes','block_device'))
                or any(type(value[name]) is not bool for name in ('readonly','autoclear','direct_io'))
                or value['device']!=source['device'] or value['inode']!=source['inode']
                or value['offset']!=0 or value['size_limit']!=0 or value['bytes']!=source['bytes']
                or value['readonly'] or not value['autoclear'] or value['number']!=int(path[9:])
                or value['block_device']!=os.makedev(7,value['number'])):
            raise ValueError('cryptsetup loop has no exact writable original kernel backing proof')
        self.loop=path

    def _create_proof(self,supplied):
        if 'lease_tools' in self.context:self.observe_loop.prove_stage(self.staged,self.bound,self.pid,supplied)

    def match(self, tail, supplied):
        if supplied!=self.next_prompt:return 'unexpected-credential-prompt'
        line=tail.split(b'\n')[-1].lstrip(b'\r').rstrip(b' \t')
        if line in VERACRYPT_ENTRY:
            if self.veracrypt and supplied < len(VERACRYPT_ENTRY) and line == VERACRYPT_ENTRY[supplied]:
                return 'prompt'
            return 'unexpected-credential-prompt'
        if line==b'Verify passphrase:':
            if self.veracrypt or self.context['action']!='create' or supplied!=1:return 'unexpected-credential-prompt'
            try:self._stage(self.staged);self._create_proof(supplied)
            except NativeProbeTimeout:return 'storage-prompt-proof-unavailable'
            except (OSError,ValueError,TypeError):return 'storage-prompt-source-mismatch'
            return 'prompt'
        prefix=b'Enter passphrase for '
        if line.startswith(prefix) and line.endswith(b':'):
            if len(line)>4352:return 'storage-prompt-source-mismatch'
            try:
                path=line[len(prefix):-1].decode('utf-8','strict')
                if self.context['action']=='create':
                    if supplied not in ({2} if self.veracrypt else {0,2}):return 'unexpected-credential-prompt'
                    self._stage(path)
                    self._create_proof(supplied)
                else:
                    if supplied>=len(self.prompts):return 'unexpected-credential-prompt'
                    self._loop(path)
            except NativeProbeTimeout:return 'storage-prompt-proof-unavailable'
            except (OSError,ValueError,TypeError,UnicodeError):return 'storage-prompt-source-mismatch'
            return 'prompt'
        # A long native path must not evade the generic 128-byte prompt guard.
        if re.search(rb'(?:passphrase|password)[^\r\n]*:[ \t]*$',line,re.I):return 'unexpected-credential-prompt'
        return 'waiting'

    def before_submit(self, supplied):
        if supplied!=self.next_prompt:raise ValueError('cryptsetup prompt submission order changed')
        if self.veracrypt:
            image = Path(self.context['image'])
            parent = open_mount_directory(str(image.parent))
            try:
                try:
                    os.stat(image.name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise ValueError('VeraCrypt create destination is no longer absent')
            finally:
                os.close(parent)
            if supplied < len(VERACRYPT_ENTRY):
                return
        if self.context['action']=='create':self._stage(self.staged);self._create_proof(supplied)
        else:self._loop(self.loop)

    def submitted(self):
        if self.context['action']=='create' and 'lease_tools' in self.context:self.observe_loop.stage_submitted(self.next_prompt)
        self.next_prompt+=1
