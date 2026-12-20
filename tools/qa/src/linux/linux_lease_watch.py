"""Keep original lease-helper pidfds until the kernel reports their termination."""

from .linux_process_identity import linux_process_identity
from .linux_process_watch import LinuxProcessWatch


def linux_pidfd_witness(watcher,descriptor,original):
    import os
    if (os.geteuid()!=0 or not isinstance(watcher,dict) or not isinstance(original,dict)
            or type(descriptor) is not int or not 0<=descriptor<=1048575):
        raise ValueError('native pidfd witness requires original processes and one bounded descriptor')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    first=linux_process_identity(watcher['pid']);helper=linux_process_identity(original['pid'])
    if (stable(first)!=stable(watcher) or stable(helper)!=stable(original)
            or first['boot']!=helper['boot'] or first['namespaces']!=helper['namespaces']
            or first['uids'][0]<=0 or first['uids']!=[first['uids'][0]]*4 or helper['uids']!=[0]*4
            or first['state'] in {'Z','X','x'} or helper['state'] in {'Z','X','x'}):
        raise ValueError('native pidfd witness changed its watcher or original helper')
    def observe():
        path='/proc/'+str(watcher['pid'])
        if os.readlink(path+'/fd/'+str(descriptor))!='anon_inode:[pidfd]':
            raise ValueError('native watcher descriptor is not a kernel process handle')
        fd=os.open(path+'/fdinfo/'+str(descriptor),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:raw=os.read(fd,16385)
        finally:os.close(fd)
        if len(raw)>16384:raise ValueError('native pidfd metadata exceeds its byte bound')
        fields={}
        for line in raw.splitlines():
            key,separator,value=line.partition(b':')
            if key in {b'Pid',b'NSpid'}:
                if not separator or key in fields:raise ValueError('native pidfd metadata repeats an identity field')
                fields[key]=value.split()
        expected=[str(original['pid']).encode('ascii')]
        if fields!={b'Pid':expected,b'NSpid':expected}:
            raise ValueError('native process handle is not bound to the live original helper')
    observe()
    if (stable(linux_process_identity(watcher['pid']))!=stable(first)
            or stable(linux_process_identity(original['pid']))!=stable(helper)):
        raise ValueError('native process changed during pidfd admission')
    observe()
    return {'schema':1,'authority':'kernel-pidfd','watcher':watcher,'fd':descriptor,'pid':original['pid'],
            'boot':original['boot'],'original_start_ticks':original['start_ticks']}


class LinuxLeaseWatch(LinuxProcessWatch):
    def __init__(self,original):
        if (not isinstance(original,dict) or original.get('system')!='Linux' or original.get('uids')!=[0]*4
                or type(original.get('pid')) is not int or original['pid']<=0
                or type(original.get('start_ticks')) is not int or original['start_ticks']<=0):
            raise ValueError('lease watcher requires the original administrator helper identity')
        super().__init__(original,0)
