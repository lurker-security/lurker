"""Read-only original process ancestry without command names or arbitrary arguments."""

from .linux_process_identity import linux_process_identity


def linux_original_ancestry(descendant,ancestor,uid):
    import os
    if (os.geteuid()!=0 or type(uid) is not int or uid<=0 or not isinstance(descendant,dict)
            or not isinstance(ancestor,dict) or descendant.get('pid')==ancestor.get('pid')):
        raise ValueError('native ancestry requires distinct original processes and the assigned caller')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    observer=linux_process_identity(os.getpid());chain=[];seen=set();current=descendant
    for depth in range(16):
        observed=linux_process_identity(current['pid'])
        if (stable(observed)!=stable(current) or observed['state'] in {'Z','X','x'} or current['state'] in {'Z','X','x'}
                or observed['boot']!=ancestor['boot'] or observed['boot']!=observer['boot']
                or observed['namespaces']!=ancestor['namespaces'] or observed['namespaces']!=observer['namespaces']
                or observed['uids'] not in ([uid]*4,[0]*4) or observed['pid'] in seen):
            raise ValueError('native ancestry changed its original birth, credentials or namespace')
        chain.append(current);seen.add(current['pid'])
        if current['pid']==ancestor['pid']:
            if stable(current)!=stable(ancestor) or ancestor['uids']!=[uid]*4:
                raise ValueError('native ancestry reached a different original caller')
            break
        if current['ppid']<=1:raise ValueError('native process is outside the original caller ancestry')
        current=ancestor if current['ppid']==ancestor['pid'] else linux_process_identity(current['ppid'])
    else:raise ValueError('native ancestry exceeds its process bound')
    for original in chain:
        current=linux_process_identity(original['pid'])
        if stable(current)!=stable(original) or current['state'] in {'Z','X','x'}:
            raise ValueError('native ancestry changed during repeated observation')
    return chain
