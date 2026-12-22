"""Bind installed Linux create prompts to original crypto processes and retirement."""

import os
from pathlib import Path
import platform
import re

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import private_directory
from lurker_lab.suites.linux.linux_create_retirement import administrator_create_absence_source
from lurker_lab.suites.linux.linux_cryptsetup_policy import administrator_create_policy_source, expected_cryptsetup_create
from lurker_lab.suites.linux.linux_process_identity import linux_original_process_absence, linux_process_identity
from lurker_lab.suites.linux.linux_process_watch import LinuxProcessWatch
from lurker_lab.suites.schema import timestamp
from .storage_prompt_authority import native_storage_query
from .storage_prompts import validate_linux_prompt_context


def create_absence_matches(value,original,*,require_absent=True):
    if not isinstance(value,dict) or not isinstance(value.get('state'),str) or value['state'] not in {'absent','replaced','present'}:
        return False
    expected={'schema':1,'pid':original['pid'],'boot':original['boot'],'original_start_ticks':original['start_ticks'],
              'state':value['state'],'original_absent':value['state']!='present'}
    return json_bytes(value)==json_bytes(expected) and (not require_absent or expected['original_absent'])


class LinuxCreatePromptAuthority:
    def __init__(self,context,root,deadline):
        self.context=validate_linux_prompt_context(context)
        if (platform.system()!='Linux' or os.geteuid()==0 or os.geteuid()!=os.getuid()
                or os.getuid()!=self.context['lock']['uid'] or self.context['action']!='create'
                or 'lease_tools' not in self.context):
            raise ValueError('create prompt authority requires its assigned installed login-user command')
        self.root=Path(root)
        if self.root!=self.root.resolve(strict=True):raise ValueError('create proof journal is not canonical')
        private_directory(self.root)
        self.deadline=timestamp(deadline);self.counter=0;self.processes=[];self.records=[]
        self.client=self.stage=self.source=None;self.watches={};self.proofs={};self.next_prompt=0;self.ready=None
        self.retirement_attempted=False;self.retirement=None

    def _observe(self,phase,watcher):
        previous=self.watches['format'].original if phase=='initialize' else None
        request={'schema':1,'lock':self.context['lock'],'image':self.context['image'],'stage':self.stage,'source':self.source,
                 'client':self.client,'cli_sha256':self.context['lease_tools']['cli_sha256'],'phase':phase,
                 'watcher':watcher,'previous_format':previous}
        request.update(self.policy_options(phase))
        if self.prompt is not None:
            request['prompt'] = self.prompt
        source=administrator_create_policy_source(allow_confirmed_reboot=self.context.get('after_reboot', False))
        return native_storage_query(self,request,source,'create-proof')

    def policy_options(self, phase):
        profile = self.context.get('create_profile')
        if profile is not None:
            return {'profile': profile}
        if phase != 'initialize' and self.context.get('filesystem') == 'ufs1':
            return {'sector_bytes': 512}
        return {}

    def _admit(self,value,phase):
        required={'schema','system','boot','scope','client','crypto','ancestry','executable','stage','source','source_fds',
                  'policy','invocation_policy_proven','format_completion_proven','client_executable','watcher','previous_format_absence'}
        uid=0 if phase=='initialize' else os.getuid()
        if (not isinstance(value,dict) or set(value)!=required or type(value['schema']) is not int or value['schema']!=1
                or value['system']!='Linux' or value['scope']!='native-cryptsetup-invocation'
                or value['boot']!=self.context['lock']['boot'] or value['client']!=self.client
                or value['stage']!=self.stage or json_bytes(value['source'])!=json_bytes(self.source)
                or value['invocation_policy_proven'] is not True or value['format_completion_proven'] is not False
                or any(not isinstance(value[name],dict) for name in ('crypto','executable','policy','client_executable'))
                or value['crypto'].get('uids')!=[uid]*4 or value['crypto'].get('boot')!=value['boot']
                or value['crypto'].get('system')!='Linux' or value['crypto'].get('birth_authority')!='proc-start-ticks'
                or not isinstance(value['crypto'].get('state'),str) or value['crypto']['state'] in {'Z','X','x'}
                or value['crypto'].get('namespaces')!=self.client['namespaces']
                or type(value['crypto'].get('pid')) is not int or value['crypto']['pid']<=0
                or type(value['crypto'].get('start_ticks')) is not int or value['crypto']['start_ticks']<=0
                or value['client_executable'].get('path')!='/usr/lib/lurker/bin/lurker'
                or value['client_executable'].get('sha256')!=self.context['lease_tools']['cli_sha256']
                or value['executable'].get('path') not in {'/usr/sbin/cryptsetup','/usr/bin/cryptsetup','/sbin/cryptsetup','/bin/cryptsetup'}
                or not isinstance(value['executable'].get('sha256'),str) or re.fullmatch('[a-f0-9]{64}',value['executable']['sha256']) is None
                or not isinstance(value['source_fds'],list) or len(value['source_fds'])>4096
                or any(type(fd) is not int or not 0<=fd<=1048575 for fd in value['source_fds'])
                or not isinstance(value['ancestry'],list) or not value['ancestry'] or len(value['ancestry'])>16
                or any(not isinstance(process,dict) for process in value['ancestry'])):
            raise ValueError('create proof differs from its installed caller, native role or original source')
        identity=lambda process:{key:item for key,item in process.items() if key!='state'}
        if (json_bytes(identity(value['ancestry'][0]))!=json_bytes(identity(value['crypto']))
                or json_bytes(identity(value['ancestry'][-1]))!=json_bytes(identity(self.client))):
            raise ValueError('create ancestry has different original endpoints')
        mapper = None
        if phase=='initialize':
            mapper = value['policy'].get('mapper')
            if not isinstance(mapper,str) or re.fullmatch(r'lurker_[A-Za-z0-9_-]{1,120}',mapper) is None:
                raise ValueError('create initialization has a different native mapper role')
            if not create_absence_matches(value['previous_format_absence'],self.watches['format'].original):
                raise ValueError('create initialization lacks original format-process absence')
        elif value['previous_format_absence'] is not None:
            raise ValueError('format proof has an unexpected previous process')
        _, _, expected = expected_cryptsetup_create(phase, mapper=mapper, **self.policy_options(phase))
        if json_bytes(value['policy'])!=json_bytes(expected):raise ValueError('create proof changed its native option policy')
        stable={key:item for key,item in value.items() if key not in {'watcher','previous_format_absence','source_fds'}}
        stable['crypto']={key:item for key,item in value['crypto'].items() if key!='state'}
        stable['ancestry']=[{key:item for key,item in process.items() if key!='state'} for process in value['ancestry']]
        stable['policy']={key:item for key,item in value['policy'].items() if key!='phase'}
        role='initialize' if phase=='initialize' else 'format'
        if role in self.proofs and json_bytes(stable)!=json_bytes(self.proofs[role]):
            raise ValueError('create proof changed its original crypto process, ancestry, source or executable')
        return stable

    def prove_stage(self,stage,source,pid,supplied,*,prompt=None):
        self.prompt = prompt
        if type(supplied) is not int or supplied!=self.next_prompt or not 0<=supplied<3 or type(pid) is not int or pid<=0:
            raise ValueError('create proof changed its original prompt sequence')
        current=linux_process_identity(pid);stable=lambda value:{key:item for key,item in value.items() if key!='state'}
        if self.client is None:self.client=current;self.stage=stage;self.source=source
        if (stable(current)!=stable(self.client) or current['ppid']!=os.getpid() or current['uids']!=[os.getuid()]*4
                or current['state'] in {'Z','X','x'} or stage!=self.stage or json_bytes(source)!=json_bytes(self.source)):
            raise ValueError('create proof changed its original guardian child or staged source')
        phase=('format','verify','initialize')[supplied];role='initialize' if supplied==2 else 'format'
        if supplied==2 and ('format' not in self.watches or self.watches['format'].bound is not True or self.watches['format'].active()):
            raise ValueError('original formatter is not kernel terminal before initialization')
        if role not in self.watches:
            value=self._observe(phase,None);self.proofs[role]=self._admit(value,phase)
            if value['watcher'] is not None:raise ValueError('initial create proof contains an unexpected process witness')
            self.watches[role]=LinuxProcessWatch(value['crypto'],0 if supplied==2 else os.getuid())
        watch=self.watches[role];value=self._observe(phase,watch.request());self._admit(value,phase);watch.bind(value['watcher'])
        self.ready=supplied;return value

    def stage_submitted(self,supplied):
        if supplied!=self.next_prompt or self.ready!=supplied:raise ValueError('create input has no current admitted native proof')
        self.next_prompt+=1;self.ready=None

    def finish_failed_format(self):
        """Check the login formatter after the client failed before initialization."""
        if (self.retirement_attempted or self.next_prompt != 2 or self.ready is not None
                or set(self.watches) != {'format'}):
            return False
        self.retirement_attempted = True
        watch = self.watches['format']
        if not watch.bound or watch.active():
            return False
        observed = linux_original_process_absence(watch.original)
        if not create_absence_matches(observed, watch.original):
            return False
        self.retirement = dict(schema=1, system='Linux', boot=self.context['lock']['boot'],
                               processes={'format': observed})
        return True

    def finish(self):
        if (self.retirement_attempted or self.next_prompt!=3 or set(self.watches)!={'format','initialize'}
                or any(watch.bound is not True for watch in self.watches.values())):
            raise ValueError('create retirement requires its complete original prompt and process roles')
        self.retirement_attempted=True
        if any(watch.active() for watch in self.watches.values()):raise ValueError('original crypto process remains kernel live')
        source=administrator_create_absence_source(allow_confirmed_reboot=self.context.get('after_reboot', False))
        value=native_storage_query(self,{'schema':1,'lock':self.context['lock'],'guardian':self.watches['format'].watcher,
                     'processes':{role:watch.original for role,watch in self.watches.items()}},source,'create-absence')
        if (not isinstance(value,dict) or set(value)!={'schema','system','boot','processes'} or type(value['schema']) is not int
                or value['schema']!=1 or value['system']!='Linux' or value['boot']!=self.context['lock']['boot']
                or not isinstance(value['processes'],dict) or set(value['processes'])!={'format','initialize'}
                or any(not create_absence_matches(value['processes'][role],watch.original,require_absent=False)
                       for role,watch in self.watches.items())):
            raise ValueError('create retirement differs from its original process births')
        self.retirement=value
        if not self.retirement_complete():raise ValueError('an original crypto process remains present, including a zombie')
        return value

    def retirement_complete(self):
        return self.retirement is not None and all(value['original_absent'] is True for value in self.retirement['processes'].values())

    def retirement_pending(self):
        return [] if self.retirement_complete() else [{'pid':watch.original['pid'],'boot':watch.original['boot'],
                'original_start_ticks':watch.original['start_ticks'],'authority':'proc-start-ticks','role':role,
                'original_absence':'unconfirmed'} for role,watch in self.watches.items()]

    def active(self):
        return ([{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
                 for process in self.processes if process.poll() is None]+[entry for watch in self.watches.values() for entry in watch.active()])

    def wait(self):
        for process in self.processes:process.wait()
        for watch in self.watches.values():watch.wait()
