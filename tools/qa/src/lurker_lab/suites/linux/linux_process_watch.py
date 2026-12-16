"""Witness and retain a caller-owned or administrator process through its pidfd."""

import os
import select

from .linux_process_identity import linux_process_identity


def linux_process_pidfd_witness(watcher,descriptor,original,expected_uid):
    import os
    if (os.geteuid()!=0 or type(expected_uid) is not int or expected_uid<0
            or not isinstance(watcher,dict) or not isinstance(original,dict)
            or type(descriptor) is not int or not 0<=descriptor<=1048575):
        raise ValueError('process witness requires original identities and one explicit credential role')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    current=linux_process_identity(watcher['pid']);target=linux_process_identity(original['pid'])
    if (stable(current)!=stable(watcher) or stable(target)!=stable(original)
            or current['uids'][0]<=0 or current['uids']!=[current['uids'][0]]*4
            or expected_uid not in {0,current['uids'][0]} or original['uids']!=[expected_uid]*4
            or current['boot']!=target['boot'] or current['namespaces']!=target['namespaces']
            or any(value['state'] in {'Z','X','x'} for value in (watcher,original,current,target))):
        raise ValueError('process witness changed its original birth, watcher, namespace or credential role')
    def observe():
        path='/proc/'+str(watcher['pid'])
        if os.readlink(path+'/fd/'+str(descriptor))!='anon_inode:[pidfd]':
            raise ValueError('process witness descriptor is not a kernel process handle')
        fd=os.open(path+'/fdinfo/'+str(descriptor),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:raw=os.read(fd,16385)
        finally:os.close(fd)
        if len(raw)>16384:raise ValueError('process witness metadata exceeds its byte bound')
        fields={}
        for line in raw.splitlines():
            key,separator,value=line.partition(b':')
            if key in {b'Pid',b'NSpid'}:
                if not separator or key in fields:raise ValueError('process witness repeats an identity field')
                fields[key]=value.split()
        expected=[str(original['pid']).encode('ascii')]
        if fields!={b'Pid':expected,b'NSpid':expected}:raise ValueError('process handle targets a different or terminal process')
    observe()
    current=linux_process_identity(watcher['pid']);target=linux_process_identity(original['pid'])
    if (stable(current)!=stable(watcher) or stable(target)!=stable(original)
            or current['state'] in {'Z','X','x'} or target['state'] in {'Z','X','x'}):
        raise ValueError('original process changed during handle admission')
    observe()
    return {'schema':1,'authority':'kernel-pidfd','watcher':watcher,'fd':descriptor,'pid':original['pid'],
            'boot':original['boot'],'original_start_ticks':original['start_ticks']}


class LinuxProcessWatch:
    def __init__(self,original,expected_uid):
        if (type(expected_uid) is not int or expected_uid not in {0,os.getuid()} or not isinstance(original,dict)
                or original.get('system')!='Linux' or original.get('uids')!=[expected_uid]*4
                or type(original.get('pid')) is not int or original['pid']<=0
                or type(original.get('start_ticks')) is not int or original['start_ticks']<=0):
            raise ValueError('process watcher requires one original caller or administrator credential role')
        self.watcher=linux_process_identity(os.getpid());self.expected_uid=expected_uid
        self.original=dict(original);self.fd=os.pidfd_open(original['pid'],0);self.bound=False
        self.poller=select.poll();self.poller.register(self.fd,select.POLLIN)

    def request(self):
        if self.fd is None:raise ValueError('original process handle is already terminal and closed')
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
                raise ValueError('process handle has no definite kernel terminal event')
            self.poller.unregister(self.fd);os.close(self.fd);self.fd=None;return []
        return [{'pid':self.original['pid'],'boot':self.original['boot'],'original_start_ticks':self.original['start_ticks'],
                 'authority':'kernel-pidfd','witness_bound':self.bound,'fd':self.fd}]

    def wait(self):
        while self.active():self.poller.poll(1000)
