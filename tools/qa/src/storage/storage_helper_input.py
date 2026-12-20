"""Keep installed helper input admission separate from noninteractive lease proof."""

import os
from pathlib import Path
import platform
import re

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.linux.linux_helper_launch import administrator_helper_launch_source
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.suites.schema import timestamp
from .storage_prompt_authority import native_storage_query


def validate_helper_admission(value):
    if (not isinstance(value,dict) or set(value)!={'schema','lock','helper_sha256'}
            or type(value['schema']) is not int or value['schema']!=1 or not isinstance(value['lock'],dict)
            or set(value['lock'])!={'schema','token','operation','machine','boot','uid','host_id'}
            or type(value['lock']['schema']) is not int or value['lock']['schema']!=1
            or value['lock'].get('host_id') not in LINUX or type(value['lock'].get('uid')) is not int or value['lock']['uid']<=0
            or any(not isinstance(value['lock'].get(name),str) or re.fullmatch(pattern,value['lock'][name]) is None
                   for name,pattern in (('token','[a-f0-9]{32}'),('machine','[a-f0-9]{64}'),
                                        ('boot','[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'),
                                        ('operation','[A-Za-z0-9][A-Za-z0-9-]{0,127}')))
            or not isinstance(value['helper_sha256'],str) or re.fullmatch('[a-f0-9]{64}',value['helper_sha256']) is None):
        raise ValueError('installed helper input requires its fixed Linux lock and package digest')
    return load_json(json_bytes(value))


def helper_input_proof_valid(value,context,guardian,child):
    try:
        context=validate_helper_admission(context);owner=context['lock']
        fields={'schema','system','birth_authority','boot','pid','state','ppid','process_group','session','start_ticks','uids','gids','namespaces'}
        for original in (guardian,child):
            if (not isinstance(original,dict) or set(original)!=fields or type(original['schema']) is not int or original['schema']!=1
                    or original['system']!='Linux' or original['birth_authority']!='proc-start-ticks' or original['boot']!=owner['boot']
                    or not isinstance(original['uids'],list) or len(original['uids'])!=4
                    or any(type(uid) is not int for uid in original['uids']) or original['uids']!=[owner['uid']]*4
                    or not isinstance(original['gids'],list) or len(original['gids'])!=4
                    or any(type(gid) is not int or not 0<=gid<=4294967295 for gid in original['gids'])
                    or original['state'] not in {'R','S','D','T','t','K','W','P','I'}
                    or any(type(original[name]) is not int or original[name]<(0 if name=='ppid' else 1)
                           for name in ('pid','ppid','process_group','session','start_ticks'))
                    or not isinstance(original['namespaces'],dict) or set(original['namespaces'])!={'mnt','pid','net','user'}
                    or any(not isinstance(item,str) or re.fullmatch(re.escape(name)+r':\[[1-9][0-9]*\]',item) is None
                           for name,item in original['namespaces'].items())):return False
        if guardian['pid']==child['pid'] or child['ppid']!=guardian['pid'] or guardian['namespaces']!=child['namespaces']:return False
        if (not isinstance(value,dict) or set(value)!={'schema','system','scope','boot','guardian','child','executable','input_policy'}
                or type(value['schema']) is not int or value['schema']!=1 or value['system']!='Linux'
                or value['scope']!='installed-helper-input-admission' or value['boot']!=owner['boot']
                or value['input_policy']!='private-memory-pipe' or json_bytes(value['guardian'])!=json_bytes(guardian)
                or json_bytes(value['child'])!=json_bytes(child)):return False
        executable=value['executable']
        return (isinstance(executable,dict) and set(executable)=={'path','sha256','device','inode','bytes','mode','uid','gid'}
                and executable['path']=='/usr/lib/lurker/bin/lurker-helper' and executable['sha256']==context['helper_sha256']
                and all(type(executable[name]) is int and executable[name]>0 for name in ('device','inode','bytes','mode'))
                and executable['bytes']<=512*1024*1024 and executable['mode']&0o170000==0o100000
                and executable['mode']&0o111==0o111 and not executable['mode']&0o022
                and type(executable['uid']) is int and executable['uid']==0 and type(executable['gid']) is int and executable['gid']==0)
    except (KeyError,TypeError,ValueError):return False


class LinuxHelperInputAuthority:
    def __init__(self,context,root,deadline):
        self.context=validate_helper_admission(context)
        if (platform.system()!='Linux' or os.geteuid()==0 or os.getuid()!=os.geteuid()
                or os.getuid()!=self.context['lock']['uid']):
            raise ValueError('helper input authority requires the assigned Linux login user')
        self.root=Path(root)
        if self.root!=self.root.resolve(strict=True):raise ValueError('helper input journal is not canonical')
        private_directory(self.root);self.deadline=timestamp(deadline);self.counter=0;self.processes=[];self.records=[]
        self.proof=None;self.attempted=False;self.guardian=self.child=None

    def admit(self,guardian,child):
        if self.attempted:raise ValueError('helper input admission cannot be replayed')
        self.attempted=True;self.guardian=guardian;self.child=child
        stable=lambda original:{key:item for key,item in original.items() if key!='state'}
        if stable(guardian)!=stable(linux_process_identity(os.getpid())) or child.get('ppid')!=os.getpid():
            raise ValueError('helper input changed its original guardian or direct child')
        value=native_storage_query(self,{'schema':1,'lock':self.context['lock'],'guardian':guardian,'child':child,
                           'helper_sha256':self.context['helper_sha256']},administrator_helper_launch_source(),'helper-input')
        if not helper_input_proof_valid(value,self.context,guardian,child):
            raise ValueError('native helper input proof differs from the original child and installed package')
        self.proof=value;return value

    def active(self):
        return [{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
                for process in self.processes if process.poll() is None]

    def wait(self):
        for process in self.processes:process.wait()
