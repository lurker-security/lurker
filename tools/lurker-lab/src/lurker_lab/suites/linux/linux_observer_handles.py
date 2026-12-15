"""Witness a frozen root observer's own pidfd without widening login-guardian APIs."""

from .linux_process_identity import linux_process_identity


def linux_root_observer_witness(descriptor,original,expected_uid):
    import os
    fields={'schema','system','birth_authority','boot','pid','state','ppid','process_group','session',
            'start_ticks','uids','gids','namespaces'}
    if (os.getuid()!=0 or os.geteuid()!=0 or type(expected_uid) is not int or not 0<=expected_uid<=4294967295
            or type(descriptor) is not int or not 0<=descriptor<=1048575
            or not isinstance(original,dict) or set(original)!=fields or type(original['schema']) is not int or original['schema']!=1
            or original['system']!='Linux' or original['birth_authority']!='proc-start-ticks'
            or any(type(original[name]) is not int or original[name]<(0 if name=='ppid' else 1)
                   for name in ('pid','ppid','process_group','session','start_ticks'))
            or any(not isinstance(original[name],list) or len(original[name])!=4
                   or any(type(value) is not int or not 0<=value<=4294967295 for value in original[name]) for name in ('uids','gids'))
            or original['uids']!=[expected_uid]*4 or original['pid']==os.getpid()):
        raise ValueError('root observer witness requires its own bounded handle and explicit original credential role')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    observer=linux_process_identity(os.getpid());current=linux_process_identity(original['pid'])
    if (observer['uids']!=[0]*4 or stable(current)!=stable(original) or observer['boot']!=original['boot']
            or observer['namespaces']!=original['namespaces']
            or any(value['state'] in {'Z','X','x'} for value in (observer,current,original))):
        raise ValueError('root observer witness changed original birth, namespace or credential role')
    def target():
        if os.readlink('/proc/self/fd/'+str(descriptor))!='anon_inode:[pidfd]':
            raise ValueError('root observer descriptor is not its own kernel process handle')
        fd=os.open('/proc/self/fdinfo/'+str(descriptor),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:raw=os.read(fd,16385)
        finally:os.close(fd)
        if len(raw)>16384:raise ValueError('root observer pidfd metadata exceeds its byte bound')
        selected={}
        for line in raw.splitlines():
            key,separator,value=line.partition(b':')
            if key in {b'Pid',b'NSpid'}:
                if not separator or key in selected:raise ValueError('root observer pidfd repeats an identity field')
                selected[key]=value.split()
        expected=[str(original['pid']).encode('ascii')]
        if selected!={b'Pid':expected,b'NSpid':expected}:
            raise ValueError('root observer handle has a foreign, terminal or nested-namespace target')
    target();current_observer=linux_process_identity(os.getpid());current=linux_process_identity(original['pid'])
    if (stable(current_observer)!=stable(observer) or stable(current)!=stable(original)
            or any(value['state'] in {'Z','X','x'} for value in (current_observer,current))):
        raise ValueError('root observer or original target changed during process-handle admission')
    target()
    return {'schema':1,'authority':'kernel-pidfd','observer':observer,'fd':descriptor,'pid':original['pid'],
            'boot':original['boot'],'original_start_ticks':original['start_ticks'],'expected_uid':expected_uid}
