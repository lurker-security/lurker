"""Journal read-only loop proofs with protected OS Python and original process handles."""

import os
from pathlib import Path
import platform
import re

from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import atomic_json
from lurker_lab.common.source import private_directory
from . import native_probe
from .bundles import load_json
from .commands import utc_now
from .linux_guard import administrator_python,root_path
from .linux_loop_identity import administrator_loop_source
from .linux_lease_admission import administrator_cli_lease_source
from .linux_lease_watch import LinuxLeaseWatch
from .linux_process_identity import linux_process_identity
from lurker_lab.common.records import json_bytes
from .schema import timestamp
from .storage_prompts import validate_linux_prompt_context


class LinuxPromptAuthority:
    def __init__(self, context, root, deadline):
        self.context=validate_linux_prompt_context(context)
        if (platform.system()!='Linux' or os.geteuid()==0 or os.getuid()!=os.geteuid()
                or os.getuid()!=self.context['lock']['uid'] or self.context['action']=='create'):
            raise ValueError('loop prompt authority requires its assigned native login-user open')
        self.root=Path(root)
        if self.root!=self.root.resolve(strict=True):raise ValueError('loop proof journal path is not canonical')
        private_directory(self.root)
        self.deadline=timestamp(deadline);self.counter=0;self.processes=[];self.records=[]
        self.client=self.lease=self.watch=None

    def __call__(self, loop):
        if 'lease_tools' in self.context:raise ValueError('installed lease authority requires its original CLI PID')
        return self._observe(loop)

    def _observe(self, loop, client=None, watcher=None):
        if not isinstance(loop,str) or re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})',loop) is None:
            raise ValueError('loop prompt authority requires an exact whole loop device')
        remaining=(self.deadline-utc_now()).total_seconds()
        if remaining<1:raise ValueError('loop proof deadline has passed before dispatch')
        # Resolve and revalidate administrator tools for every proof. Do not
        # invoke a user-managed SDK interpreter, wrapper or mutable module as root.
        python=administrator_python()
        sudo=str(root_path(Path('/usr/bin/sudo').resolve(strict=True)))
        if Path(sudo).name!='sudo':raise ValueError('loop proof sudo differs from the native system tool')
        self.counter+=1;label='loop-proof-'+str(self.counter)
        request=self.root/(label+'-request.json')
        value={'schema':1,'lock':self.context['lock'],'image':self.context['image'],
               'expected_image':self.context['source'],'loop':loop}
        source=administrator_loop_source()
        if client is not None:
            value.update(client=client,watcher=watcher,**self.context['lease_tools'])
            source=administrator_cli_lease_source()
        atomic_json(request,value)
        argv=['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-loop-proof',str(request),
              sudo,'-n',python,'-I','-S','-B','-c',source]
        previous=set(native_probe._probe_children)
        try:
            result=native_probe.native_query(self.root,label,argv,timeout=min(10,int(remaining)),limit=16384)
        finally:
            for process in native_probe._probe_children:
                if process not in previous:
                    self.processes.append(process)
        self.records.append(result)
        if result['exit']!=0 or result['stderr']['bytes'] or result['stdout']['bytes']>16384:
            raise ValueError('native loop proof did not complete with one bounded observation')
        return load_json(Path(result['stdout']['path']).read_bytes())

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
            lease,self.lease=self._admit(value,loop)
            if lease['watcher'] is not None:raise ValueError('initial helper proof contains an unexpected watcher')
            self.watch=LinuxLeaseWatch(lease['helper'])
        value=self._observe(loop,self.client,self.watch.request())
        lease,_=self._admit(value,loop);self.watch.bind(lease['watcher'])
        return value

    def active(self):
        return ([{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
                for process in self.processes if process.poll() is None]+(self.watch.active() if self.watch is not None else []))

    def wait(self):
        for process in self.processes:process.wait()
        if self.watch is not None:self.watch.wait()
