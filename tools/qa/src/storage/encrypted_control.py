"""Owned native Linux encrypted fixture for independent storage-admission controls."""

import inspect

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_guard import guard_owner,root_directory,root_path,save_record
from lurker_lab.suites.linux.linux_loop_identity import observe_linux_loop,storage_source_record
from lurker_lab.suites.linux.linux_state import mount_inventory
from lurker_lab.suites.linux.linux_storage_identity import administrator_storage_source,luks2_header_identity,linux_mapper_identity,observe_linux_storage
from lurker_lab.common.mount_paths import mount_root_metadata,open_mount_directory
from .mounted_identity import linux_mount_identity,mount_unescape
from .storage_native_command import storage_native_command


CONTROL_BASE='/srv/build/lurker/protected/lab/encrypted-controls'


def encrypted_control_tools():
    from pathlib import Path
    import shutil
    result={}
    for name in ('cryptsetup','mkfs.btrfs','mount','umount'):
        path=shutil.which(name,path='/usr/sbin:/usr/bin:/sbin:/bin')
        if path is None:raise ValueError('native encrypted control prerequisite is unavailable')
        result[name]=str(root_path(Path(path).resolve(strict=True)))
    return result


def encrypted_control_inspect(owner):
    import os
    from pathlib import Path
    guard_owner(owner)
    base=Path(CONTROL_BASE);prefix=base/owner['token']
    if not os.path.lexists(base):
        root_path(base.parent,True)
        return {'schema':1,'scope':'native-encrypted-control','state':'absent','lock':owner}
    root_path(base,True)
    if not os.path.lexists(prefix):return {'schema':1,'scope':'native-encrypted-control','state':'absent','lock':owner}
    root_path(prefix,True);journal=root_path(prefix/'journal',True)
    claim=load_json(root_path(journal/'claim.json').read_bytes())
    state=load_json(root_path(journal/'state.json').read_bytes())
    if claim['lock']!=owner or claim['scope']!='native-encrypted-control':raise ValueError('native encrypted control has a foreign original owner')
    return {'schema':1,'scope':claim['scope'],'lock':owner,'state':state['status'],'claim':claim,'observation':state}


def encrypted_control_source_check(claim):
    import os
    from pathlib import Path
    image=Path(claim['image']);parent=open_mount_directory(str(image.parent))
    try:descriptor=os.open(image.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    finally:os.close(parent)
    try:
        if storage_source_record(os.fstat(descriptor))!=claim['source']:
            raise ValueError('native encrypted control source changed')
        if claim.get('header') is not None and luks2_header_identity(descriptor)!=claim['header']:
            raise ValueError('native encrypted control LUKS2 UUID changed')
    finally:os.close(descriptor)


def encrypted_control_leaf_check(claim):
    import os
    from pathlib import Path
    for row in mount_inventory(Path('/proc/self/mountinfo').read_text()):
        if mount_unescape(row['mountpoint'])==claim['mountpoint']:raise ValueError('native encrypted control leaf is already mounted')
    descriptor=open_mount_directory(claim['mountpoint'])
    try:
        if mount_root_metadata(os.fstat(descriptor))!=claim['leaf'] or os.listdir(descriptor):
            raise ValueError('native encrypted control leaf changed or is not empty')
    finally:os.close(descriptor)


def encrypted_control_attach(claim, journal):
    import errno
    import fcntl
    import os
    encrypted_control_source_check(claim)
    source=os.open(claim['image'],os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if storage_source_record(os.fstat(source))!=claim['source']:raise ValueError('native encrypted source changed before attachment')
        control=os.open('/dev/loop-control',os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            for attempt in range(32):
                number=fcntl.ioctl(control,0x4c82);path='/dev/loop'+str(number)
                loop=os.open(path,os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
                try:
                    try:fcntl.ioctl(loop,0x4c00,source)
                    except OSError as error:
                        if error.errno==errno.EBUSY:continue
                        raise
                    save_record(journal/'loop.json',{'schema':1,'path':path,'source':claim['source']})
                    observe_linux_loop({'schema':1,'lock':claim['lock'],'image':claim['image'],
                                        'expected_image':claim['source'],'loop':path})
                    return path
                finally:os.close(loop)
            raise ValueError('native encrypted control loop allocation stayed busy')
        finally:os.close(control)
    finally:os.close(source)


def encrypted_control_release_loop(claim, loop):
    import errno
    import fcntl
    import os
    observed=observe_linux_loop({'schema':1,'lock':claim['lock'],'image':claim['image'],'expected_image':claim['source'],'loop':loop})
    descriptor=os.open(loop,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if os.fstat(descriptor).st_rdev!=observed['block_device']:raise ValueError('original encrypted control loop changed')
        fcntl.ioctl(descriptor,0x4c01)
        try:fcntl.ioctl(descriptor,0x4c05,bytearray(232),True)
        except OSError as error:
            if error.errno!=errno.ENXIO:raise
        else:raise ValueError('original encrypted control loop remains attached')
    finally:os.close(descriptor)


def encrypted_control_unreferenced(claim):
    import errno
    import fcntl
    import os
    from pathlib import Path
    import re
    import struct
    expected=claim['source'];matches=[]
    devices=[p for p in Path('/sys/class/block').iterdir() if re.fullmatch(r'loop(?:0|[1-9][0-9]{0,6})',p.name)]
    if len(devices)>4096:raise ValueError('native loop retirement inventory exceeds its bound')
    for device in devices:
        try:descriptor=os.open('/dev/'+device.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
        except FileNotFoundError:continue
        try:
            packet=bytearray(232)
            try:fcntl.ioctl(descriptor,0x4c05,packet,True)
            except OSError as error:
                if error.errno in {errno.ENXIO,errno.ENODEV}:continue
                raise
            backing,inode=struct.unpack_from('=QQ',packet)
            if (backing,inode)==(expected['device'],expected['inode']):matches.append(device.name)
        finally:os.close(descriptor)
    if matches:raise ValueError('native encrypted source is still attached to a kernel loop')
    entries=[p for p in Path('/proc').iterdir() if p.name.isdigit()]
    if not entries or len(entries)>100000:raise ValueError('native process retirement inventory is unavailable')
    observed=0;probes=0
    def birth(entry):
        raw=(entry/'stat').read_text();end=raw.rfind(')');fields=raw[end+1:].split()
        if end<0 or len(fields)<20 or not fields[19].isdigit():raise ValueError('native process birth is unavailable')
        return fields[19]
    for entry in entries:
        try:
            original=birth(entry)
            for row in (entry/'maps').read_text().splitlines():
                fields=row.split(None,5)
                if len(fields)<5:raise ValueError('native process map is malformed')
                major,minor=fields[3].split(':')
                if (int(major,16),int(minor,16),int(fields[4]))==(os.major(expected['device']),os.minor(expected['device']),expected['inode']):
                    raise ValueError('native encrypted source still has a mapped process reference')
            for descriptor in (entry/'fd').iterdir():
                probes+=1
                if probes>1000000:raise ValueError('native descriptor retirement inventory exceeds its bound')
                try:info=descriptor.stat()
                except FileNotFoundError:continue
                if (info.st_dev,info.st_ino)==(expected['device'],expected['inode']):
                    raise ValueError('native encrypted source still has an open process reference')
            if birth(entry)!=original:raise ValueError('native process changed during retirement observation')
            observed+=1
        except (FileNotFoundError,ProcessLookupError):continue
    if not observed:raise ValueError('native retirement has no complete process observations')
    return {'kernel_loops':0,'process_references':0,'observed_processes':observed,'descriptor_probes':probes}


def encrypted_control_operation(request):
    import fcntl
    import os
    from pathlib import Path
    import pwd
    if (not isinstance(request,dict) or type(request.get('schema')) is not int or request['schema']!=1
            or request.get('action') not in {'create','mount','unmount'}
            or set(request)!=({'schema','action','lock','retire'} if request['action']=='unmount' else {'schema','action','lock','passphrase'})):
        raise ValueError('native encrypted control request differs from its fixed action')
    owner=guard_owner(request['lock']);action=request['action']
    secret=None
    if action=='unmount':
        if type(request['retire']) is not bool:raise ValueError('native encrypted control retirement policy must be Boolean')
    else:
        value=request['passphrase']
        if (not isinstance(value,str) or not 16<=len(value)<=64 or not value.isascii()
                or any(ord(c)<32 or ord(c)>126 for c in value)):
            raise ValueError('native encrypted control requires its private credential')
        secret=value.encode('ascii')
    tools=encrypted_control_tools();base=Path(CONTROL_BASE);prefix=base/owner['token']
    if action=='create':
        root_directory(base,0o755)
        if os.path.lexists(prefix):raise ValueError('native encrypted control cannot recreate an original fixture')
        prefix.mkdir(mode=0o755);prefix.chmod(0o755);journal=root_directory(prefix/'journal')
        source_parent=root_directory(prefix/'source',0o755);mountpoint=prefix/'mnt';mountpoint.mkdir(mode=0o700)
        user=pwd.getpwuid(owner['uid']);os.chown(mountpoint,user.pw_uid,user.pw_gid)
        image=source_parent/'image';descriptor=os.open(image,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            os.ftruncate(descriptor,536870912);os.fchown(descriptor,user.pw_uid,user.pw_gid);os.fsync(descriptor)
            source=storage_source_record(os.fstat(descriptor))
        finally:os.close(descriptor)
        claim={'schema':1,'scope':'native-encrypted-control','lock':owner,'image':str(image),'source':source,
               'mountpoint':str(mountpoint),'leaf':mount_root_metadata(mountpoint.stat()),
               'mapper_name':'lurkerlab_'+owner['token'],'header':None,'filesystem_uuid':None}
        state={'schema':1,'status':'new','iteration':-1}
        save_record(journal/'claim.json',claim);save_record(journal/'state.json',state)
    else:
        inspected=encrypted_control_inspect(owner);claim=inspected['claim'];state=inspected['observation'];journal=root_path(prefix/'journal',True)
    guard=os.open(journal/'guard',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        root_path(journal/'guard');fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if (action=='create' and state['status']!='new') or (action=='mount' and state['status']!='closed'):
            raise ValueError('native encrypted control action cannot repeat or bypass its original state')
        if action=='unmount' and state['status'] not in {'open','mounted','closing','closed'}:
            raise ValueError('native encrypted control cannot close uncertain preparation')
        encrypted_control_source_check(claim)
        if state['status']=='closed':encrypted_control_leaf_check(claim)
        iteration=state['iteration']+1
        run=lambda label,argv,credential=None:storage_native_command(journal,'i'+str(iteration)+'-'+label,argv,credential)
        if action!='unmount':
            encrypted_control_leaf_check(claim)
            state={'schema':1,'status':'preparing','iteration':iteration};save_record(journal/'state.json',state)
            if action=='create':
                run('format',[tools['cryptsetup'],'luksFormat','--type','luks2','-c','aes-xts-plain64','-s','512',
                              '--pbkdf','argon2id','--pbkdf-memory','1048576','-i','5000','--use-urandom',
                              '--batch-mode','--key-file','-',claim['image']],secret)
                descriptor=os.open(claim['image'],os.O_RDONLY|os.O_NOFOLLOW)
                try:claim['header']=luks2_header_identity(descriptor)
                finally:os.close(descriptor)
                save_record(journal/'claim.json',claim)
            loop=encrypted_control_attach(claim,journal);state['loop']=loop;save_record(journal/'state.json',state)
            mapper='/dev/mapper/'+claim['mapper_name']
            if os.path.lexists(mapper):raise ValueError('native encrypted control mapper is already present')
            run('open',[tools['cryptsetup'],'open','--type','luks','--key-file','-',loop,claim['mapper_name']],secret)
            if action=='create':run('mkfs',[tools['mkfs.btrfs'],mapper])
            run('mount',[tools['mount'],'-t','btrfs','-o','compress=zstd',mapper,claim['mountpoint']])
            if action=='create':
                user=pwd.getpwuid(owner['uid']);os.chown(claim['mountpoint'],user.pw_uid,user.pw_gid);os.chmod(claim['mountpoint'],0o700)
            descriptor=open_mount_directory(claim['mountpoint'])
            try:mounted=linux_mount_identity(claim['mountpoint'],descriptor)
            finally:os.close(descriptor)
            observation={'schema':1,'lock':owner,'image':claim['image'],'expected_image':claim['source'],
                         'loop':loop,'mountpoint':claim['mountpoint'],'expected_mount':mounted}
            state.update(status='mounted',request=observation);save_record(journal/'state.json',state)
            chain=observe_linux_storage(observation)
            if claim['filesystem_uuid'] is not None and chain['btrfs']['filesystem_uuid']!=claim['filesystem_uuid']:
                raise ValueError('native encrypted control filesystem UUID changed on reopen')
            claim['filesystem_uuid']=chain['btrfs']['filesystem_uuid'];save_record(journal/'claim.json',claim)
            state.update(status='open',chain=chain);save_record(journal/'state.json',state)
        elif state['status'] in {'open','mounted','closing'}:
            chain=observe_linux_storage(state['request'])
            if chain['mapper']['name']!=claim['mapper_name']:raise ValueError('native encrypted control owns a different mapper')
            save_record(journal/'state.json',state|{'status':'closing','iteration':iteration})
            run('unmount',[tools['umount'],claim['mountpoint']]);encrypted_control_leaf_check(claim)
            mapper=linux_mapper_identity(chain['btrfs']['device_path'])
            if mapper!=chain['mapper']:raise ValueError('original encrypted control mapper changed before normal close')
            run('close',[tools['cryptsetup'],'close',claim['mapper_name']])
            if os.path.lexists('/dev/mapper/'+claim['mapper_name']):raise ValueError('original encrypted control mapper remains present')
            encrypted_control_release_loop(claim,state['loop'])
            state={'schema':1,'status':'closed','iteration':iteration};save_record(journal/'state.json',state)
        if action=='unmount' and request['retire']:
            encrypted_control_leaf_check(claim);encrypted_control_source_check(claim)
            if os.path.lexists('/dev/mapper/'+claim['mapper_name']):raise ValueError('retired encrypted control mapper was recreated')
            released=encrypted_control_unreferenced(claim)
            os.unlink(claim['image']);os.rmdir(prefix/'source');os.rmdir(claim['mountpoint'])
            state={'schema':1,'status':'retired','iteration':iteration,'release':released};save_record(journal/'state.json',state)
        guard_owner(owner)
        return state
    finally:os.close(guard)


def administrator_encrypted_control_source():
    source=administrator_storage_source().rsplit('\ntry:\n raw=',1)[0]
    source+='\n_storage_children=[]\nCONTROL_BASE='+repr(CONTROL_BASE)+'\n'
    functions=[root_directory,save_record,storage_native_command,encrypted_control_tools,encrypted_control_inspect,
               encrypted_control_source_check,encrypted_control_leaf_check,encrypted_control_attach,
               encrypted_control_release_loop,encrypted_control_unreferenced,encrypted_control_operation]
    source+='\n'.join(inspect.getsource(function) for function in functions)
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('native encrypted control request exceeds its bound')
 encrypted_control_operation(load_json(raw))
 print(json.dumps({'ok':True,'logs':[],'error':None}))
except BaseException as error:
 print(json.dumps({'ok':False,'logs':[],'error':'native encrypted control refused'}))
 raise SystemExit(1)
finally:
 for process in _storage_children:process.wait()
'''
    if len(source.encode())>=128*1024:raise ValueError('native encrypted control source exceeds its bound')
    return source


def administrator_encrypted_inspect_source():
    source=administrator_storage_source().rsplit('\ntry:\n raw=',1)[0]
    source+='\nCONTROL_BASE='+repr(CONTROL_BASE)+'\n'+inspect.getsource(encrypted_control_inspect)
    source+='''
try:
 raw=sys.stdin.buffer.read(16385)
 request=load_json(raw)
 if len(raw)>16384 or not isinstance(request,dict) or set(request)!={'schema','lock'} or type(request['schema']) is not int or request['schema']!=1:raise ValueError('invalid inspection')
 print(json.dumps(encrypted_control_inspect(request['lock']),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__}))
 raise SystemExit(1)
'''
    return source
