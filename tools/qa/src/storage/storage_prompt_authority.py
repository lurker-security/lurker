"""Journal read-only loop proofs with protected OS Python and original process handles."""

import os
from pathlib import Path
import platform
import re

from lurker_lab.common.transport.jobs import process_identity
from lurker_lab.common.records import atomic_json
from lurker_lab.common.source import private_directory
from lurker_lab.common.checks import native_probe
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.commands import utc_now
from lurker_lab.suites.linux.linux_guard import administrator_python,root_path
from lurker_lab.suites.linux.linux_loop_identity import administrator_loop_source
from lurker_lab.suites.linux.linux_lease_admission import administrator_cli_lease_source
from lurker_lab.suites.linux.linux_cli_source import administrator_cli_source_lease_source
from lurker_lab.suites.linux.linux_lease_retirement import administrator_lease_absence_source
from lurker_lab.suites.linux.linux_lease_watch import LinuxLeaseWatch
from lurker_lab.suites.linux.linux_process_identity import linux_process_identity
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.schema import timestamp
from .storage_prompts import validate_linux_prompt_context


def native_storage_query(authority, value, source, prefix):
    remaining=(authority.deadline-utc_now()).total_seconds()
    if remaining<1:raise ValueError('loop proof deadline has passed before dispatch')
    # Resolve and revalidate administrator tools for every proof. Do not
    # invoke a user-managed SDK interpreter, wrapper or mutable module as root.
    python=administrator_python()
    sudo=str(root_path(Path('/usr/bin/sudo').resolve(strict=True)))
    if Path(sudo).name!='sudo':raise ValueError('loop proof sudo differs from the native system tool')
    authority.counter+=1;label=prefix+'-'+str(authority.counter)
    request=authority.root/(label+'-request.json')
    atomic_json(request,value)
    argv=['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-loop-proof',str(request),
          sudo,'-n',python,'-I','-S','-B','-c',source]
    def started(process,identity):
        # The inspection runner supplies this exact original handle. A global
        # retention list can also contain unrelated concurrent inspections.
        authority.processes.append(process)
    # Starting the last read-only observer can take more than ten seconds on a busy guest.
    limit = 60 if prefix == 'lease-absence' else 10
    result=native_probe.native_query(authority.root,label,argv,timeout=min(limit,int(remaining)),limit=16384,on_start=started)
    authority.records.append(result)
    if result['exit']!=0 or result['stderr']['bytes'] or result['stdout']['bytes']>16384:
        raise ValueError('native loop proof did not complete with one bounded observation')
    return load_json(Path(result['stdout']['path']).read_bytes())

class LinuxPromptAuthority:
    def __init__(self, context, root, deadline):
        self.context=validate_linux_prompt_context(context)
        if (platform.system()!='Linux' or os.geteuid()==0 or os.getuid()!=os.geteuid()
                or os.getuid()!=self.context['lock']['uid'] or (self.context['action']=='create'
                and self.context.get('create_profile', {}).get('backend') != 'veracrypt')):
            raise ValueError('loop prompt authority requires its assigned native login-user open')
        self.root=Path(root)
        if self.root!=self.root.resolve(strict=True):raise ValueError('loop proof journal path is not canonical')
        private_directory(self.root)
        self.deadline=timestamp(deadline);self.counter=0;self.processes=[];self.records=[]
        self.client=self.lease=self.watch=None
        self.retirement_attempted=False;self.retirement=None

    def __call__(self, loop):
        if 'lease_tools' in self.context:raise ValueError('installed lease authority requires its original CLI PID')
        return self._observe(loop)

    def prove_vault_loop(self, stage, source, loop):
        if self.context['action'] != 'create' or self.context['create_profile']['backend'] != 'veracrypt':
            raise ValueError('VeraCrypt create requires its original private file.')
        request = dict(schema=1, lock=self.context['lock'], image=stage, expected_image=source, loop=loop)
        value = self._query(request, administrator_loop_source(), 'initialize-proof')
        if (value['source'] != source or value['loop'] != loop or value['image'] != stage
                or value['readonly'] or not value['autoclear'] or value['boot'] != self.context['lock']['boot']):
            raise ValueError('The initialization loop does not hold the private file.')

    def _observe(self, loop, client=None, watcher=None):
        discover=loop is None and client is not None and 'lease_tools' in self.context
        if not discover and (not isinstance(loop,str) or re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})',loop) is None):
            raise ValueError('loop prompt authority requires an exact whole loop device')
        value={'schema':1,'lock':self.context['lock'],'image':self.context['image'],
               'expected_image':self.context['source'],'loop':loop}
        source=administrator_loop_source()
        if client is not None:
            value.update(client=client,watcher=watcher,**self.context['lease_tools'])
            reopened = self.context.get('after_reboot', False)
            source=administrator_cli_lease_source(allow_confirmed_reboot=reopened)
            if discover:
                del value['loop']
                source=administrator_cli_source_lease_source(allow_confirmed_reboot=reopened)
        return self._query(value,source,'loop-proof')

    def _query(self, value, source, prefix):
        return native_storage_query(self,value,source,prefix)

    def _admit(self,value,loop):
        lease=value.get('lease') if isinstance(value,dict) else None
        expected={'schema','system','boot','source','loop','client','helper','source_fds','loop_fds','control',
                  'client_executable','helper_executable','endpoint','watcher'}
        if (not isinstance(lease,dict) or set(lease)!=expected or type(lease['schema']) is not int or lease['schema']!=1 or lease['system']!='Linux'
                or any(not isinstance(lease[name],dict) for name in ('helper','client_executable','helper_executable'))
                or lease['boot']!=self.context['lock']['boot'] or lease['source']!=self.context['source']
                or lease['client']!=self.client or lease['helper'].get('uids')!=[0]*4
                or lease['loop']!={key:item for key,item in value.items() if key!='lease'} or value.get('loop')!=loop
                or any(lease[role+'_executable'].get('path')!='/usr/lib/lurker/bin/'+name
                       or lease[role+'_executable'].get('sha256')!=self.context['lease_tools'][('cli' if role=='client' else role)+'_sha256']
                       for role,name in (('client','lurker'),('helper','lurker-helper')))):
            raise ValueError('native installed lease proof differs from its admitted CLI source and tools')
        stable={key:item for key,item in lease.items() if key!='watcher'}
        for role in ('client','helper'):stable[role]={key:item for key,item in stable[role].items() if key!='state'}
        if self.lease is not None and json_bytes(stable)!=json_bytes(self.lease):
            raise ValueError('native installed lease changed its original helper, source or control peer')
        return lease,stable

    def prove_source(self,pid):
        return self.prove(None,pid)

    def prove(self,loop,pid):
        if 'lease_tools' not in self.context or type(pid) is not int or pid<=0:
            raise ValueError('installed lease proof requires its fixed tools and original CLI PID')
        current=linux_process_identity(pid)
        stable=lambda value:{key:item for key,item in value.items() if key!='state'}
        if self.client is None:self.client=current
        if (stable(current)!=stable(self.client) or current['uids']!=[os.getuid()]*4
                or current['ppid']!=os.getpid() or current['state'] in {'Z','X','x'}):
            raise ValueError('installed CLI changed its original guardian child identity')
        if self.watch is None:
            value=self._observe(loop,self.client)
            if loop is None:
                loop=value.get('loop') if isinstance(value,dict) else None
                if not isinstance(loop,str) or re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})',loop) is None:
                    raise ValueError('source discovery did not return one exact whole loop device')
            lease,self.lease=self._admit(value,loop)
            if lease['watcher'] is not None:raise ValueError('initial helper proof contains an unexpected watcher')
            self.watch=LinuxLeaseWatch(lease['helper'])
        if loop is None:loop=self.lease['loop']['loop']
        value=self._observe(loop,self.client,self.watch.request())
        lease,_=self._admit(value,loop);self.watch.bind(lease['watcher'])
        return value

    def finish(self):
        if ('lease_tools' not in self.context or self.watch is None or self.watch.bound is not True
                or self.lease is None or self.retirement_attempted):
            raise ValueError('lease retirement requires one original admitted helper and no previous attempt')
        self.retirement_attempted=True
        if self.watch.active():raise ValueError('original helper has no kernel terminal event')
        source=administrator_lease_absence_source(allow_confirmed_reboot=self.context.get('after_reboot', False))
        value=self._query({'schema':1,'lock':self.context['lock'],'guardian':self.watch.watcher,
                           'helper':self.watch.original}, source, 'lease-absence')
        expected={'schema':1,'pid':self.watch.original['pid'],'boot':self.context['lock']['boot'],
                  'original_start_ticks':self.watch.original['start_ticks']}
        helper=value.get('helper') if isinstance(value,dict) else None
        if (not isinstance(value,dict) or set(value)!={'schema','system','boot','helper'}
                or type(value['schema']) is not int or value['schema']!=1 or value['system']!='Linux'
                or value['boot']!=expected['boot'] or not isinstance(helper,dict)
                or helper.get('state') not in {'absent','replaced','present'}
                or type(helper.get('original_absent')) is not bool
                or json_bytes(helper)!=json_bytes(expected|{'state':helper['state'],'original_absent':helper['state']!='present'})):
            raise ValueError('original helper absence proof differs from the admitted birth')
        self.retirement=value
        if not helper['original_absent']:raise ValueError('original helper remains present, including an unreaped zombie')
        return value

    def retirement_complete(self):
        return self.retirement is not None and self.retirement['helper']['original_absent'] is True

    def retirement_pending(self):
        if self.retirement_complete():return []
        if self.watch is None:return []
        return [{'pid':self.watch.original['pid'],'boot':self.watch.original['boot'],
                 'original_start_ticks':self.watch.original['start_ticks'],'authority':'proc-start-ticks',
                 'original_absence':'unconfirmed'}]

    def active(self):
        return ([{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
                for process in self.processes if process.poll() is None]+(self.watch.active() if self.watch is not None else []))

    def wait(self):
        for process in self.processes:process.wait()
        if self.watch is not None:self.watch.wait()
