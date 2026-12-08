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

    def __call__(self, loop):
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
        atomic_json(request,{'schema':1,'lock':self.context['lock'],'image':self.context['image'],
                             'expected_image':self.context['source'],'loop':loop})
        argv=['/bin/sh','-c','request=$1; shift; exec "$@" < "$request"','native-loop-proof',str(request),
              sudo,'-n',python,'-I','-S','-B','-c',administrator_loop_source()]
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

    def active(self):
        return [{'pid':process.pid,'signature':process_identity(process.pid,'UTC'),'signature_tz':'UTC'}
                for process in self.processes if process.poll() is None]

    def wait(self):
        for process in self.processes:process.wait()
