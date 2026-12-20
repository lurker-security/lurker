"""Join a live native source/loop lease to its original process and control peer."""

import inspect

from .linux_loop_identity import administrator_loop_source
from .linux_process_fds import linux_fdinfo,linux_process_descriptors
from .linux_process_identity import (decode_linux_process_stat,decode_linux_process_status,linux_proc_bytes,
                                     linux_process_boot,linux_process_identity,linux_process_stat,linux_original_process_absence)
from .linux_unix_peer import decode_unix_peer,linux_unix_peer


def linux_lease_source_peer(client,helper,source,loop):
    import os
    import platform
    if (os.geteuid()!=0 or platform.system()!='Linux' or not isinstance(source,dict)
            or set(source)!={'device','inode','mode','uid','gid','links','bytes'}
            or any(type(value) is not int or value<0 for value in source.values())
            or source.get('mode')!=0o100600 or source.get('links')!=1 or source.get('bytes')!=536870912
            or type(source.get('uid')) is not int or source['uid']<=0
            or not isinstance(loop,dict) or loop.get('autoclear') is not True or loop.get('readonly') is not False
            or loop.get('offset')!=0 or loop.get('size_limit')!=0 or loop.get('bytes')!=source['bytes']
            or loop.get('source')!=source or not isinstance(client,dict) or not isinstance(helper,dict)
            or client.get('pid')==helper.get('pid')):
        raise ValueError('native lease join requires the original private writable autoclear source')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    current_client=linux_process_identity(client['pid']);current_helper=linux_process_identity(helper['pid'])
    observer=linux_process_identity(os.getpid())
    if (stable(current_client)!=stable(client) or stable(current_helper)!=stable(helper)
            or helper['uids']!=[0]*4 or client['uids'] not in ([source['uid']]*4,[0]*4)
            or any(value['boot']!=loop['boot'] for value in (client,helper,observer))
            or client['namespaces']!=helper['namespaces'] or helper['namespaces']!=observer['namespaces']
            or any(value['state'] in {'Z','X','x'} for value in (client,helper,current_client,current_helper))):
        raise ValueError('native lease process, credentials, namespace or original birth changed')
    client_fds=linux_process_descriptors(client['pid']);helper_fds=linux_process_descriptors(helper['pid'])
    source_keys=set(source)
    source_fds=[entry for entry in helper_fds if entry['kind']=='regular'
                and {key:entry[key] for key in source_keys}==source and entry['flags']&0x200000==0
                and entry['flags']&os.O_ACCMODE in {os.O_RDONLY,os.O_RDWR}]
    loop_fds=[entry for entry in helper_fds if entry['kind']=='block' and entry['rdevice']==loop['block_device']
              and entry['flags']&0x200000==0 and entry['flags']&os.O_ACCMODE==os.O_RDWR]
    if not source_fds or not loop_fds:raise ValueError('native helper does not hold the exact readable source and writable loop')
    clients={entry['inode']:entry for entry in client_fds if entry['kind']=='socket'}
    sockets=[entry for entry in helper_fds if entry['kind']=='socket']
    if len(clients)>128 or len(sockets)>128:raise ValueError('native lease socket inventory exceeds its bound')
    pairs={}
    for descriptor in sockets:
        try:peer=linux_unix_peer(descriptor['inode'])
        except ValueError:continue  # A different socket supplies no positive lease association.
        selected=clients.get(peer['peer_inode'])
        if selected is None:continue
        opposite=linux_unix_peer(selected['inode'])
        if (peer['uid']!=0 or opposite['uid']!=client['uids'][0] or opposite['peer_inode']!=descriptor['inode']):
            raise ValueError('native lease control socket is not the original bidirectional client peer')
        pairs[(descriptor['inode'],selected['inode'])]=(descriptor,selected,peer,opposite)
    if len(pairs)!=1:raise ValueError('native lease does not have one exact original control peer')
    helper_socket,client_socket,helper_peer,client_peer=next(iter(pairs.values()))
    admitted_helper=[*source_fds,*loop_fds,helper_socket];admitted_client=[client_socket]
    for process,admitted in ((helper,admitted_helper),(client,admitted_client)):
        observed={entry['fd']:entry for entry in linux_process_descriptors(process['pid'])}
        if any(observed.get(entry['fd'])!=entry for entry in admitted):
            raise ValueError('native lease changed an admitted descriptor during observation')
        current=linux_process_identity(process['pid'])
        if stable(current)!=stable(process) or current['state'] in {'Z','X','x'}:
            raise ValueError('native lease process changed during descriptor admission')
    if (linux_unix_peer(helper_socket['inode'],helper_peer['cookie'])!=helper_peer
            or linux_unix_peer(client_socket['inode'],client_peer['cookie'])!=client_peer):
        raise ValueError('native lease control peer changed its original socket cookie')
    return {'schema':1,'system':'Linux','boot':loop['boot'],'source':source,'loop':loop,'client':client,'helper':helper,
            'source_fds':[entry['fd'] for entry in source_fds],'loop_fds':[entry['fd'] for entry in loop_fds],
            'control':{'client_fd':client_socket['fd'],'helper_fd':helper_socket['fd'],'client':client_peer,'helper':helper_peer}}


def lease_primitives_source(*, allow_confirmed_reboot=False):
    # This is a library of stdlib definitions, not a root SDK entry point.
    source=administrator_loop_source(allow_confirmed_reboot=allow_confirmed_reboot).rsplit('\ntry:\n raw=',1)[0]
    functions=[linux_proc_bytes,decode_linux_process_stat,decode_linux_process_status,linux_process_boot,
               linux_process_stat,linux_process_identity,linux_original_process_absence,linux_fdinfo,
               linux_process_descriptors,decode_unix_peer,linux_unix_peer,linux_lease_source_peer]
    source+='\n'+'\n'.join(inspect.getsource(function) for function in functions)
    if len(source.encode())>=128*1024:raise ValueError('native lease primitive source exceeds its bound')
    return source
