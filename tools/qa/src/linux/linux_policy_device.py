"""Own a disposable plain loop for the L08 login-user device refusal."""

import inspect

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.encrypted_control import (encrypted_control_attach,encrypted_control_release_loop,
                                encrypted_control_source_check,encrypted_control_unreferenced)
from .linux_guard import guard_owner,root_directory,root_path,save_record
from .linux_loop_identity import administrator_loop_source,observe_linux_loop,storage_source_record


POLICY_DEVICE_BASE='/srv/build/lurker/protected/lab/policy-devices'


def policy_device_node(loop):
    import os
    import stat
    info=os.lstat(loop)
    if not stat.S_ISBLK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o002:
        raise ValueError('policy fixture loop node is not an administrator-owned block device')
    return {'device':info.st_dev,'inode':info.st_ino,'mode':info.st_mode,'uid':info.st_uid,
            'gid':info.st_gid,'links':info.st_nlink,'rdevice':info.st_rdev}


def policy_loop_units():
    from pathlib import Path
    import re
    names=[entry.name for entry in Path('/sys/class/block').iterdir() if re.fullmatch(r'loop(?:0|[1-9][0-9]{0,6})',entry.name)]
    if len(names)>4096:raise ValueError('policy fixture loop inventory exceeds its native bound')
    return sorted(int(name[4:]) for name in names)


def policy_device_writes(loop):
    from pathlib import Path
    raw=Path('/sys/class/block',Path(loop).name,'stat').read_bytes()
    if len(raw)>4096:raise ValueError('policy device statistics exceed their native bound')
    fields=raw.split()
    if len(fields) not in {11,15,17} or any(not value.isdigit() for value in fields):
        raise ValueError('policy device statistics have an unknown native layout')
    values=[int(value) for value in fields]
    if values[8]:raise ValueError('policy device still has an I/O request in progress')
    return {'writes':values[4:8],'discards':values[11:15],'flushes':values[15:17]}


def policy_device_digest(claim):
    import hashlib
    import os
    descriptor=os.open(claim['image'],os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(descriptor)
        if storage_source_record(before)!=claim['source']:raise ValueError('policy device backing source changed its original identity')
        digest=hashlib.sha256();count=0
        while count<=536870912:
            block=os.read(descriptor,min(1024*1024,536870913-count))
            if not block:break
            count+=len(block);digest.update(block)
        stable=lambda info:(storage_source_record(info),info.st_mtime_ns,info.st_ctime_ns)
        if (count!=536870912 or stable(os.fstat(descriptor))!=stable(before)
                or stable(os.lstat(claim['image']))!=stable(before)):
            raise ValueError('policy device backing bytes or source changed during observation')
        return digest.hexdigest()
    finally:os.close(descriptor)


def verify_policy_device(claim):
    loop=claim['loop']['loop']
    observed=observe_linux_loop({'schema':1,'lock':claim['lock'],'image':claim['image'],
                                 'expected_image':claim['source'],'loop':loop})
    if (observed!=claim['loop'] or policy_device_node(loop)!=claim['node']
            or policy_device_digest(claim)!=claim['sha256'] or policy_device_writes(loop)!=claim['writes']):
        raise ValueError('policy device changed its original source, node, bytes or write activity')
    return {'source_unchanged':True,'node_unchanged':True,'bytes_unchanged':True,'writes_unchanged':True}


def remove_new_policy_loop(claim):
    import fcntl
    import os
    from pathlib import Path
    if not claim['new_unit']:return
    loop=claim['loop']['loop'];number=claim['loop']['number']
    if policy_device_node(loop)!=claim['node']:raise ValueError('new policy loop node changed before ordinary removal')
    control=os.open('/dev/loop-control',os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:fcntl.ioctl(control,0x4c81,number)  # LOOP_CTL_REMOVE refuses an active unit.
    finally:os.close(control)
    if Path('/sys/class/block','loop'+str(number)).exists():raise ValueError('new policy loop unit remains after ordinary removal')


def policy_device_operation(request):
    import fcntl
    import os
    from pathlib import Path
    import pwd
    import re
    if (not isinstance(request,dict) or set(request)!={'schema','lock','transaction','action'}
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['transaction'],str) or re.fullmatch('[a-f0-9]{32}',request['transaction']) is None
            or request['action'] not in {'prepare','inspect','verify','retire'}):
        raise ValueError('policy device request differs from its fixed contract')
    owner=guard_owner(request['lock']);transaction=request['transaction'];action=request['action']
    prefix=Path(POLICY_DEVICE_BASE)/transaction
    if action=='prepare':
        root_directory(POLICY_DEVICE_BASE,0o755)
        if os.path.lexists(prefix):raise ValueError('policy device cannot repeat its original preparation')
        prefix.mkdir(mode=0o700);prefix.chmod(0o700);root_path(prefix,True)
        save_record(prefix/'intent.json',request)
        image=prefix/'image';user=pwd.getpwuid(owner['uid'])
        descriptor=os.open(image,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            os.ftruncate(descriptor,536870912);os.fchown(descriptor,user.pw_uid,user.pw_gid)
            marker=b'Lurker lab disposable device refusal fixture.\n'
            os.pwrite(descriptor,marker,0);os.pwrite(descriptor,marker,536870912-len(marker));os.fsync(descriptor)
            source=storage_source_record(os.fstat(descriptor))
        finally:os.close(descriptor)
        claim={'schema':1,'scope':'linux-device-refusal','lock':owner,'transaction':transaction,
               'image':str(image),'source':source,'header':None}
        save_record(prefix/'claim.json',claim);save_record(prefix/'state.json',{'schema':1,'status':'preparing'})
    else:
        root_path(prefix,True)
        original=load_json(root_path(prefix/'intent.json').read_bytes())
        if original!={'schema':1,'lock':owner,'transaction':transaction,'action':'prepare'}:
            raise ValueError('policy device has a different original preparation owner')
    guard=os.open(prefix/'guard',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        root_path(prefix/'guard');fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
        claim=load_json(root_path(prefix/'claim.json').read_bytes());state=load_json(root_path(prefix/'state.json').read_bytes())
        if (claim.get('scope')!='linux-device-refusal' or claim.get('lock')!=owner or claim.get('transaction')!=transaction
                or claim.get('image')!=str(prefix/'image')):
            raise ValueError('policy device changed its protected original claim')
        if action=='prepare':
            units=policy_loop_units();claim['sha256']=policy_device_digest(claim)
            loop=encrypted_control_attach(claim,prefix)
            observed=observe_linux_loop({'schema':1,'lock':owner,'image':claim['image'],'expected_image':claim['source'],'loop':loop})
            if observed['readonly'] or observed['autoclear'] or observed['offset'] or observed['size_limit']:
                raise ValueError('policy device is not the original complete writable persistent loop')
            claim.update(loop=observed,node=policy_device_node(loop),writes=policy_device_writes(loop),new_unit=observed['number'] not in units)
            save_record(prefix/'claim.json',claim);state={'schema':1,'status':'ready'}
        elif action in {'verify','retire'}:
            if state!={'schema':1,'status':'ready'}:raise ValueError('policy device has no completed original preparation')
            verified=verify_policy_device(claim)
            if action=='retire':
                save_record(prefix/'state.json',{'schema':1,'status':'retiring','verification':verified})
                encrypted_control_release_loop(claim,claim['loop']['loop'])
                released=encrypted_control_unreferenced(claim);remove_new_policy_loop(claim)
                os.unlink(claim['image']);state={'schema':1,'status':'retired','release':released,'verification':verified}
        save_record(prefix/'state.json',state);guard_owner(owner)
        return {'schema':1,'claim':claim,'state':state}
    finally:os.close(guard)


def administrator_policy_device_source():
    source=administrator_loop_source().rsplit('\ntry:\n raw=',1)[0]+'\nPOLICY_DEVICE_BASE='+repr(POLICY_DEVICE_BASE)+'\n'
    source+='\n'.join(inspect.getsource(function) for function in (root_directory,save_record,
         encrypted_control_source_check,encrypted_control_attach,encrypted_control_release_loop,encrypted_control_unreferenced,
         policy_device_node,policy_loop_units,policy_device_writes,policy_device_digest,verify_policy_device,
         remove_new_policy_loop,policy_device_operation))
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('policy device request exceeds its byte bound')
 print(json.dumps(policy_device_operation(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'policy device refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('policy device program exceeds its byte bound')
    return source
