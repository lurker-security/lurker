"""Read kernel process birth/session identity and prove absence without signaling."""


def linux_proc_bytes(pid,name):
    import os
    import platform
    if platform.system()!='Linux' or type(pid) is not int or not 1<=pid<=2147483647 or name not in {'stat','status'}:
        raise ValueError('native process read requires one exact PID and fixed metadata field')
    directory=os.open('/proc/'+str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:descriptor=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
    finally:os.close(directory)
    try:
        data=bytearray()
        while len(data)<=16384:
            block=os.read(descriptor,min(4096,16385-len(data)))
            if not block:break
            data.extend(block)
        if len(data)>16384:raise ValueError('native process metadata exceeds its byte bound')
        return bytes(data)
    finally:os.close(descriptor)


def decode_linux_process_stat(raw,pid):
    if type(raw) is not bytes or len(raw)>16384 or type(pid) is not int or pid<=0:
        raise ValueError('native process stat has invalid bounded input')
    prefix=str(pid).encode('ascii')+b' (';end=raw.rfind(b')')
    if not raw.startswith(prefix) or end<len(prefix):raise ValueError('native process stat has a different PID or command boundary')
    values=raw[end+1:].split()
    if len(values)<20 or values[0] not in (b'R',b'S',b'D',b'Z',b'T',b't',b'X',b'x',b'K',b'W',b'P',b'I'):
        raise ValueError('native process stat has an unknown state or missing birth field')
    fields={}
    for name,index,minimum in (('ppid',1,0),('process_group',2,1),('session',3,1),('start_ticks',19,1)):
        value=values[index]
        if not value.isdigit() or len(value)>20 or int(value)<minimum or str(int(value)).encode()!=value:
            raise ValueError('native process stat has malformed identity fields')
        fields[name]=int(value)
    return {'pid':pid,'state':values[0].decode('ascii'),**fields}


def decode_linux_process_status(raw,pid):
    if type(raw) is not bytes or len(raw)>16384:raise ValueError('native process status has invalid bounded input')
    selected={}
    for line in raw.splitlines():
        key,separator,tail=line.partition(b':')
        if key in {b'Pid',b'Tgid',b'Uid',b'Gid'}:
            if not separator or key in selected:raise ValueError('native process status repeats an identity field')
            values=tail.split()
            if (len(values)!=(4 if key in {b'Uid',b'Gid'} else 1)
                    or any(not value.isdigit() or len(value)>10 or str(int(value)).encode()!=value for value in values)):
                raise ValueError('native process status has malformed credential IDs')
            selected[key]=[int(value) for value in values]
    if (set(selected)!={b'Pid',b'Tgid',b'Uid',b'Gid'} or selected[b'Pid']!=[pid] or selected[b'Tgid']!=[pid]):
        raise ValueError('native process status has a different original process or thread group')
    return {'uids':selected[b'Uid'],'gids':selected[b'Gid']}


def linux_process_boot():
    from pathlib import Path
    import uuid
    with Path('/proc/sys/kernel/random/boot_id').open('rb') as stream:raw=stream.read(65)
    try:
        value=raw.decode('ascii').strip();valid=len(raw)<=64 and str(uuid.UUID(value))==value and uuid.UUID(value).int>0
    except (UnicodeError,ValueError):valid=False
    if not valid:raise ValueError('native process observation lacks its canonical boot identity')
    return value


def linux_process_stat(pid):
    return decode_linux_process_stat(linux_proc_bytes(pid,'stat'),pid)


def linux_process_identity(pid):
    import os
    import re
    boot=linux_process_boot();first=linux_process_stat(pid);credentials=decode_linux_process_status(linux_proc_bytes(pid,'status'),pid)
    namespaces={}
    for name in ('mnt','pid','net','user'):
        value=os.readlink('/proc/'+str(pid)+'/ns/'+name)
        if re.fullmatch(re.escape(name)+r':\[[1-9][0-9]*\]',value) is None:
            raise ValueError('native process namespace identity is malformed')
        namespaces[name]=value
    current=linux_process_stat(pid)
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    if (stable(first)!=stable(current) or credentials!=decode_linux_process_status(linux_proc_bytes(pid,'status'),pid)
            or linux_process_boot()!=boot
            or any(os.readlink('/proc/'+str(pid)+'/ns/'+name)!=value for name,value in namespaces.items())):
        raise ValueError('native process identity changed during observation')
    return {'schema':1,'system':'Linux','birth_authority':'proc-start-ticks','boot':boot,**current,**credentials,'namespaces':namespaces}


def linux_original_process_absence(original):
    if (not isinstance(original,dict) or original.get('system')!='Linux' or original.get('birth_authority')!='proc-start-ticks'
            or type(original.get('pid')) is not int or not 1<=original['pid']<=2147483647
            or type(original.get('start_ticks')) is not int or original['start_ticks']<=0 or original.get('boot')!=linux_process_boot()):
        raise ValueError('native process absence requires its original birth and current boot')
    try:current=linux_process_stat(original['pid'])
    except FileNotFoundError:state='absent'
    else:state='replaced' if current['start_ticks']!=original['start_ticks'] else 'present'
    # A zombie remains present. A timeout, unavailable namespace or unreadable
    # metadata is never translated into absence.
    return {'schema':1,'pid':original['pid'],'boot':original['boot'],'original_start_ticks':original['start_ticks'],
            'state':state,'original_absent':state in {'absent','replaced'}}
