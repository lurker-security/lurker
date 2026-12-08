"""Keep original lease-helper pidfds until the kernel reports their termination."""

import os
import select

from .linux_process_identity import linux_process_identity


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


class LinuxLeaseWatch:
    def __init__(self,original):
        if (not isinstance(original,dict) or original.get('system')!='Linux' or original.get('uids')!=[0]*4
                or type(original.get('pid')) is not int or original['pid']<=0
                or type(original.get('start_ticks')) is not int or original['start_ticks']<=0):
            raise ValueError('lease watcher requires the original administrator helper identity')
        self.watcher=linux_process_identity(os.getpid())
        self.original=dict(original);self.fd=os.pidfd_open(original['pid'],0);self.bound=False
        self.poller=select.poll();self.poller.register(self.fd,select.POLLIN)

    def request(self):
        if self.fd is None:raise ValueError('original lease process handle is already terminal and closed')
        return {'process':self.watcher,'fd':self.fd}

    def bind(self,witness):
        if self.fd is None:raise ValueError('a terminal closed process handle cannot acquire a live witness')
        expected={'schema':1,'authority':'kernel-pidfd','watcher':self.watcher,'fd':self.fd,'pid':self.original['pid'],
                  'boot':self.original['boot'],'original_start_ticks':self.original['start_ticks']}
        if witness!=expected:raise ValueError('native witness differs from the held original process handle')
        self.bound=True

    def active(self):
        if self.fd is None:return []
        events=self.poller.poll(0)
        if events:
            if len(events)!=1 or events[0][0]!=self.fd or not events[0][1]&select.POLLIN:
                raise ValueError('native process handle has no definite kernel terminal event')
            self.poller.unregister(self.fd);os.close(self.fd);self.fd=None
            return []
        return [{'pid':self.original['pid'],'boot':self.original['boot'],'original_start_ticks':self.original['start_ticks'],
                 'authority':'kernel-pidfd','witness_bound':self.bound,'fd':self.fd}]

    def wait(self):
        while self.active():self.poller.poll(1000)
