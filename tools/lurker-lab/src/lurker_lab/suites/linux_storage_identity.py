"""Read-only LUKS2, mapper, loop and mounted Btrfs source-chain admission."""

import inspect

from lurker_lab.common.records import json_bytes,reject_constant,unique_object
from .bundles import load_json
from .linux_btrfs_identity import decode_btrfs_identity,linux_btrfs_identity
from .linux_crypt_target import decode_crypt_status,linux_crypt_target
from .linux_guard import guard_owner,root_path
from .linux_loop_identity import decode_loop_status,observe_linux_loop,storage_source_record
from .linux_luks2_profile import decode_luks2_copy,project_luks2_aes_profile,read_luks2_aes_profile
from .linux_state import mount_inventory
from .mount_paths import mount_root_metadata,open_mount_directory
from .mounted_identity import linux_mount_identity,mount_unescape


def luks2_header_identity(descriptor):
    import os
    import struct
    import uuid
    packet=os.pread(descriptor,512,0)
    if len(packet)!=512 or packet[:6]!=b'LUKS\xba\xbe' or struct.unpack_from('>H',packet,6)[0]!=2:
        raise ValueError('owned image has no primary LUKS2 header')
    size=struct.unpack_from('>Q',packet,8)[0]
    if (size<16384 or size>4*1024*1024 or size&(size-1) or struct.unpack_from('>Q',packet,256)[0]!=0
            or packet[72:104].split(b'\0',1)[0] not in {b'sha256',b'sha512'}):
        raise ValueError('owned image has an unknown primary LUKS2 header geometry')
    raw=packet[168:208]
    if raw[36:]!=b'\0'*4:raise ValueError('owned image LUKS2 UUID is not canonically terminated')
    identifier=raw[:36].decode('ascii','strict')
    if str(uuid.UUID(identifier))!=identifier or not uuid.UUID(identifier).int:
        raise ValueError('owned image has no canonical positive LUKS2 UUID')
    # Identity only. This does not validate header checksums, cipher/KDF or
    # passphrase verifiers; those require the separate create-profile probe.
    return {'format':'luks2','uuid':identifier,'primary_header_bytes':size}


def linux_mapper_identity(path):
    import os
    from pathlib import Path
    import re
    import stat
    canonical=Path(path).resolve(strict=True)
    if re.fullmatch(r'/dev/dm-(?:0|[1-9][0-9]{0,6})',str(canonical)) is None:
        raise ValueError('decrypted filesystem is not on a whole native mapper device')
    directory=open_mount_directory('/dev')
    try:descriptor=os.open(canonical.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
    finally:os.close(directory)
    try:
        info=os.fstat(descriptor)
        if not stat.S_ISBLK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o002:
            raise ValueError('native mapper node has an unsafe device identity')
        root=Path('/sys/class/block',canonical.name)
        if root.resolve(strict=True)!=Path('/sys/devices/virtual/block',canonical.name):
            raise ValueError('native mapper sysfs topology is not canonical')
        def read(name):
            with (root/name).open('rb') as stream:value=stream.read(4097)
            if len(value)>4096:raise ValueError('native mapper observation exceeds its byte bound')
            return value.decode('ascii','strict').strip()
        dev,size,readonly,name,identifier=(read(key) for key in ('dev','size','ro','dm/name','dm/uuid'))
        if (dev!=str(os.major(info.st_rdev))+':'+str(os.minor(info.st_rdev))
                or not size.isascii() or not size.isdecimal() or int(size)<=0 or readonly not in {'0','1'}
                or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.+-]{0,126}',name) is None
                or re.fullmatch(r'CRYPT-LUKS2-[a-f0-9]{32}-'+re.escape(name),identifier) is None):
            raise ValueError('native mapper UUID, geometry, name or access is malformed')
        slaves=list((root/'slaves').iterdir())
        if len(slaves)!=1 or re.fullmatch(r'loop(?:0|[1-9][0-9]{0,6})',slaves[0].name) is None:
            raise ValueError('native mapper does not have exactly one whole loop backing device')
        if slaves[0].resolve(strict=True)!=Path('/sys/devices/virtual/block',slaves[0].name):
            raise ValueError('native mapper loop dependency is not canonical')
        result={'path':str(canonical),'kernel_name':canonical.name,'device':dev,'block_device':info.st_rdev,
                'bytes':int(size)*512,'readonly':readonly=='1','name':name,'uuid':identifier,'loop':'/dev/'+slaves[0].name}
        result['target']=linux_crypt_target(result)
        current=os.lstat(canonical)
        if (info.st_dev,info.st_ino,info.st_mode,info.st_rdev)!=(current.st_dev,current.st_ino,current.st_mode,current.st_rdev):
            raise ValueError('native mapper node changed during observation')
        return result
    finally:os.close(descriptor)


def observe_linux_storage(request):
    import os
    from pathlib import Path
    import platform
    if (os.geteuid()!=0 or platform.system()!='Linux' or not isinstance(request,dict)
            or set(request)!={'schema','lock','image','expected_image','loop','mountpoint','expected_mount'}
            or type(request['schema']) is not int or request['schema']!=1):
        raise ValueError('native storage admission requires its fixed administrator request')
    owner=guard_owner(request['lock'])
    if request['mountpoint']=='/':raise ValueError('native storage admission cannot select the OS root')
    descriptor=open_mount_directory(request['mountpoint'])
    source=parent=None
    try:
        mounted=linux_mount_identity(request['mountpoint'],descriptor)
        if (json_bytes(mounted)!=json_bytes(request['expected_mount']) or mounted['filesystem']!='btrfs'
                or mounted['readonly'] is not False or mounted['mount_root']!='/'):
            raise ValueError('native storage mount differs from its held default writable Btrfs identity')
        filesystem=linux_btrfs_identity(descriptor)
        mapper=linux_mapper_identity(filesystem['device_path'])
        if mapper['readonly'] or filesystem['device_bytes']!=mapper['bytes'] or mapper['loop']!=request['loop']:
            raise ValueError('native Btrfs backing does not match the complete writable mapper extent')
        loop_request={name:request[name] for name in ('schema','lock','image','expected_image','loop')}
        loop=observe_linux_loop(loop_request,live_payload=True)
        if mapper['bytes']>=loop['bytes'] or loop['readonly']:
            raise ValueError('native encrypted source has no complete writable payload extent')
        image=Path(request['image']);parent=open_mount_directory(str(image.parent))
        source=os.open(image.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        if storage_source_record(os.fstat(source))!=request['expected_image']:
            raise ValueError('native storage source changed after kernel loop admission')
        header=luks2_header_identity(source)
        if mapper['uuid']!='CRYPT-LUKS2-'+header['uuid'].replace('-','')+'-'+mapper['name']:
            raise ValueError('native mapper does not carry the owned LUKS2 image UUID')
        profile=read_luks2_aes_profile(source)
        if profile['uuid']!=header['uuid'] or profile['payload_bytes']!=mapper['bytes']:
            raise ValueError('native mapper extent differs from the independently checked LUKS2 payload')
        stable_filesystem=lambda value:{key:item for key,item in value.items() if key!='bytes_used'}
        guard_owner(request['lock'])
        if (json_bytes(linux_mount_identity(request['mountpoint'],descriptor))!=json_bytes(mounted)
                or stable_filesystem(linux_btrfs_identity(descriptor))!=stable_filesystem(filesystem)
                or linux_mapper_identity(filesystem['device_path'])!=mapper
                or observe_linux_loop(loop_request,live_payload=True)!=loop or luks2_header_identity(source)!=header
                or read_luks2_aes_profile(source)!=profile
                or storage_source_record(os.fstat(source))!=request['expected_image']
                or storage_source_record(os.stat(image.name,dir_fd=parent,follow_symlinks=False))!=request['expected_image']):
            raise ValueError('native encrypted storage chain changed during admission')
        return {'schema':1,'system':'Linux','boot':owner['boot'],'image':request['image'],
                'source':request['expected_image'],'mount':mounted,'btrfs':filesystem,'mapper':mapper,'loop':loop,
                'header':header,'profile':profile}
    finally:
        if source is not None:os.close(source)
        if parent is not None:os.close(parent)
        os.close(descriptor)


def administrator_storage_source():
    functions=[unique_object,reject_constant,json_bytes,load_json,root_path,guard_owner,open_mount_directory,
               mount_root_metadata,mount_inventory,mount_unescape,linux_mount_identity,storage_source_record,
               decode_loop_status,observe_linux_loop,decode_btrfs_identity,linux_btrfs_identity,
               luks2_header_identity,decode_luks2_copy,project_luks2_aes_profile,read_luks2_aes_profile,
               decode_crypt_status,linux_crypt_target,linux_mapper_identity,observe_linux_storage]
    source='import json,os,re,stat,sys\nfrom pathlib import Path\n'+'\n'.join(inspect.getsource(function) for function in functions)
    source+='''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('storage observation request exceeds its bound')
 print(json.dumps(observe_linux_storage(load_json(raw)),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':'native storage observation refused'},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native storage observer source exceeds its bound')
    return source
