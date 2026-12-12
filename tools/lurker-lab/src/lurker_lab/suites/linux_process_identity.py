"""Read kernel process birth/session identity and prove absence without signaling."""

from lurker_lab.common.linux_process_birth import (
    decode_linux_process_stat, linux_proc_bytes, linux_process_boot, linux_process_stat,
)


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
