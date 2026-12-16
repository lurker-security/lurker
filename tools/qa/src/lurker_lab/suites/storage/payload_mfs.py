"""OpenBSD's fixed memory FFS provider, with native FSID and original daemon birth."""

from lurker_lab.suites.openbsd.openbsd_mount import observe_openbsd_mount
from lurker_lab.suites.file_crypto.isolation_startup import startup_process


def control_mfs_provider(claim, query):
    import platform
    import re
    if platform.system()!='OpenBSD' or claim.get('fixture')!='mfs':
        raise ValueError('memory FFS provider belongs only to the assigned OpenBSD control')
    native=observe_openbsd_mount({'schema':1,'lock':claim['lock'],'path':claim['mountpoint']})
    match=re.fullmatch(r'mfs:([1-9][0-9]*)',native['source'])
    if native['filesystem']!='mfs' or native['readonly'] or match is None:
        raise ValueError('native memory FFS mount has no exact provider source')
    process=startup_process(query,int(match[1]))
    observed=query(['/bin/ps','-p',str(process['pid']),'-o','uid=','-o','comm='])
    if observed['exit']!=0 or observed['stderr'] or observed['stdout'].split()!=['0','mount_mfs']:
        raise ValueError('native memory FFS provider has a different owner or command')
    return {'schema':1,'native':native,'process':process}


def control_mfs_terminal(provider, query, absent):
    import time
    # The normal native unmount releases the memory FFS daemon. A deadline
    # never authorizes signalling it or declaring its disappearance.
    for attempt in range(100):
        if absent(query,provider['process']):
            return {'schema':1,'process':provider['process'],'original_absent':True}
        time.sleep(0.05)
    raise ValueError('original memory FFS provider is still live after normal unmount')
