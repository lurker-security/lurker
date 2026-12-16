"""Read-only original process ancestry without command names or arbitrary arguments."""

from .linux_process_identity import linux_process_identity
from .linux_guard import root_path


def linux_original_ancestry(descendant,ancestor,uid):
    import os
    from pathlib import Path
    if (os.geteuid()!=0 or type(uid) is not int or uid<=0 or not isinstance(descendant,dict)
            or not isinstance(ancestor,dict) or descendant.get('pid')==ancestor.get('pid')):
        raise ValueError('native ancestry requires distinct original processes and the assigned caller')
    stable=lambda value:{key:item for key,item in value.items() if key!='state'}
    observer=linux_process_identity(os.getpid());chain=[];seen=set();current=descendant;sudo_executables={}
    executable_record=lambda info:(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,
                                    info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    for depth in range(16):
        observed=linux_process_identity(current['pid'])
        if (stable(observed)!=stable(current) or observed['state'] in {'Z','X','x'} or current['state'] in {'Z','X','x'}
                or observed['boot']!=ancestor['boot'] or observed['boot']!=observer['boot']
                or observed['namespaces']!=ancestor['namespaces'] or observed['namespaces']!=observer['namespaces']
                or observed['pid'] in seen):
            raise ValueError('native ancestry changed its original birth, credentials or namespace')
        if observed['uids'] not in ([uid]*4,[0]*4):
            if observed['pid'] in {descendant['pid'],ancestor['pid']} or observed['uids']!=[uid,0,0,0]:
                raise ValueError('native ancestry has a foreign mixed credential role')
            sudo=root_path(Path('/usr/bin/sudo').resolve(strict=True));expected=executable_record(sudo.stat())
            if (os.readlink('/proc/'+str(observed['pid'])+'/exe')!=str(sudo)
                    or executable_record(os.stat('/proc/'+str(observed['pid'])+'/exe'))!=expected):
                raise ValueError('native mixed-credential ancestor is not the protected system sudo inode')
            sudo_executables[observed['pid']]=(str(sudo),expected)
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
        if original['pid'] in sudo_executables:
            path,expected=sudo_executables[original['pid']];sudo=root_path(Path('/usr/bin/sudo').resolve(strict=True))
            if (str(sudo)!=path or os.readlink('/proc/'+str(original['pid'])+'/exe')!=path
                    or executable_record(os.stat('/proc/'+str(original['pid'])+'/exe'))!=expected
                    or executable_record(sudo.stat())!=expected):
                raise ValueError('protected native sudo ancestor changed during observation')
    return chain
