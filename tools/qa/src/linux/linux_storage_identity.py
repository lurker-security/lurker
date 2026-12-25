"""Read-only LUKS, mapper, loop and mounted filesystem source-chain admission."""

import inspect

from lurker_lab.common.records import json_bytes,reject_constant,unique_object
from lurker_lab.suites.bundles import load_json
from .linux_apfs_identity import apfs_object_checksum, decode_apfs_superblock, linux_apfs_identity
from .linux_btrfs_identity import decode_btrfs_identity,linux_btrfs_identity
from .linux_crypt_target import decode_crypt_status,linux_crypt_target
from lurker_lab.suites.storage.fat32_identity import decode_fat32_boot_sector
from .linux_exfat_identity import decode_exfat_boot_sector, linux_exfat_identity
from .linux_hammer2_identity import decode_hammer2_superblock, hammer2_header_crc, linux_hammer2_identity
from .linux_ext4_identity import decode_ext4_superblock, linux_ext4_identity
from .linux_guard import confirmed_linux_handoff, guard_owner, root_path
from .linux_loop_identity import decode_loop_status,observe_linux_loop,storage_source_record
from .linux_luks1_profile import decode_luks1_profile, read_luks1_profile
from .linux_luks2_profile import decode_luks2_copy,project_luks2_profile,read_luks2_profile
from .linux_mapper_superblock import observe_mapper_superblock
from .linux_ntfs_identity import NTFS_MOUNTS, decode_ntfs_boot_sector, linux_ntfs_identity
from .linux_state import mount_inventory
from .linux_ufs1_identity import check_ufs1_mount, decode_ufs1_superblock, linux_ufs1_identity
from .linux_ufs2_identity import UFS2_OBSERVERS, observe_linux_ufs2
from .linux_xfs_identity import decode_xfs_superblock, linux_xfs_identity
from .linux_zfs_identity import decode_zfs_pool, linux_zfs_identity, protected_zfs_tool, read_linux_zfs_pool
from lurker_lab.common.mount_paths import mount_root_metadata,open_mount_directory
from lurker_lab.suites.storage.mounted_identity import linux_mount_identity,mount_unescape
from lurker_lab.suites.storage.storage_commands import TCRYPT_BLOCK_FILESYSTEMS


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


def linux_mapper_identity(path, *, luks_format='luks2'):
    import os
    from pathlib import Path
    import re
    import stat
    if luks_format not in {'luks1','luks2','tcrypt'}:
        raise ValueError('unknown native encrypted mapper format')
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
        uuid_prefix = 'CRYPT-TCRYPT-' if luks_format == 'tcrypt' else 'CRYPT-'+luks_format.upper()+r'-[a-f0-9]{32}-'
        if (dev!=str(os.major(info.st_rdev))+':'+str(os.minor(info.st_rdev))
                or not size.isascii() or not size.isdecimal() or int(size)<=0 or readonly not in {'0','1'}
                or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.+-]{0,126}',name) is None
                or re.fullmatch(uuid_prefix+re.escape(name),identifier) is None):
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


def linux_storage_route(request, owner, *, allow_ufs=False, native_filesystem=None):
    import re

    if "filesystem" not in request:
        if native_filesystem is not None:
            raise ValueError("the frozen native filesystem route is missing")
        return {"type": "btrfs"}
    route = request["filesystem"]
    if not isinstance(route, dict):
        raise ValueError("native storage route is outside its frozen observer")
    kind = route.get("type")
    if (kind in TCRYPT_BLOCK_FILESYSTEMS and kind == native_filesystem and set(route) == {"type"}
            and owner.get("host_id") in {"archlinux", "debian", "fedora", "gentoo", "opensuse", "ubuntu"}):
        return route
    if not allow_ufs:
        raise ValueError("native storage route is outside its frozen observer")
    if (kind == "ufs1" and native_filesystem in (None, "ufs1") and set(route) == {"type"}
            and owner.get("host_id") in {"archlinux", "debian", "fedora", "gentoo", "opensuse", "ubuntu"}):
        return route
    if (kind == "ufs2" and native_filesystem in (None, "ufs2") and set(route) == {"type", "driver_sha256"}
            and owner.get("host_id") in {"archlinux", "debian", "fedora", "gentoo", "opensuse", "ubuntu"}
            and isinstance(route["driver_sha256"], str)
            and re.fullmatch("[a-f0-9]{64}", route["driver_sha256"])):
        return route
    raise ValueError("native storage route is not assigned to this host")


def linux_profile_mapper(profile, *, luks_format='luks2'):
    """Resolve a unique dm-crypt mapping by the protected fixture's LUKS UUID."""
    from pathlib import Path
    import re
    import uuid

    if luks_format not in {'luks1', 'luks2'} or profile.get('format') != luks_format:
        raise ValueError('native mapper lookup differs from its admitted LUKS format')
    prefix = "CRYPT-" + luks_format.upper() + "-" + uuid.UUID(profile["uuid"]).hex + "-"
    matches = []
    for index, path in enumerate(Path("/sys/class/block").iterdir(), 1):
        if index > 4096:
            raise ValueError("native mapper search exceeds its device count bound")
        if re.fullmatch(r"dm-(?:0|[1-9][0-9]{0,6})", path.name) is None:
            continue
        try:
            with (path / "dm/uuid").open("rb") as stream:
                value = stream.read(4097)
        except FileNotFoundError:
            continue
        if len(value) > 4096:
            raise ValueError("native mapper UUID exceeds its size bound")
        if value.startswith(prefix.encode("ascii")):
            mapper = linux_mapper_identity("/dev/" + path.name, luks_format=luks_format)
            if mapper["uuid"] != prefix + mapper["name"]:
                raise ValueError("native mapper UUID changed during lookup")
            matches.append(mapper)
    if len(matches) != 1:
        raise ValueError("native storage requires one mapper for its original fixture")
    return matches[0]


def linux_tcrypt_mount_mapper(mount, kind):
    import re

    source = mount['source']
    if kind == 'zfs':
        if mount['filesystem'] != 'zfs' or re.fullmatch(r'lurker_[A-Za-z0-9_-]{1,120}', source) is None:
            raise ValueError('The OpenZFS mount lacks the original VeraCrypt pool name')
        source = '/dev/mapper/' + source
    return linux_mapper_identity(source, luks_format='tcrypt')


def linux_storage_mount_chain(descriptor, mount, profile, route, *, luks_format='luks2'):
    kind = route["type"]
    if kind == "btrfs":
        if mount["filesystem"] != "btrfs":
            raise ValueError("native storage mount differs from its default Btrfs identity")
        filesystem = linux_btrfs_identity(descriptor)
        mapper = linux_mapper_identity(filesystem["device_path"], luks_format=luks_format)
        if filesystem["device_bytes"] != mapper["bytes"]:
            raise ValueError("native Btrfs backing does not match the mapper extent")
    else:
        if luks_format == 'tcrypt':
            mapper = linux_tcrypt_mount_mapper(mount, kind)
        else:
            mapper = linux_profile_mapper(profile, luks_format=luks_format)
        if kind == "ufs1":
            if luks_format != 'tcrypt' and profile["sector_bytes"] != 512:
                raise ValueError("native UFS1 requires the observed LUKS sector size of 512 bytes")
            # The descriptor-backed observer also checks the mapper's native logical sector size.
            filesystem = linux_ufs1_identity(mount, mapper)
        elif kind == "ufs2":
            filesystem = observe_linux_ufs2(mount, mapper, route["driver_sha256"])
        elif kind == "ext4":
            filesystem = linux_ext4_identity(mount, mapper)
        elif kind == "xfs":
            filesystem = linux_xfs_identity(mount, mapper)
        elif kind == "ntfs":
            filesystem = linux_ntfs_identity(mount, mapper)
        elif kind == "fat32":
            filesystem = observe_mapper_superblock(mount, mapper, "vfat", decode_fat32_boot_sector, offset=0, size=512)
        elif kind == "exfat":
            filesystem = linux_exfat_identity(mount, mapper)
        elif kind == 'hammer2':
            filesystem = linux_hammer2_identity(mount, mapper)
        elif kind == 'zfs':
            filesystem = linux_zfs_identity(mount, mapper)
        elif kind == 'apfs':
            filesystem = linux_apfs_identity(mount, mapper)
        else:
            raise ValueError("unknown native storage filesystem")
    return filesystem, mapper


def stable_linux_filesystem(kind, filesystem):
    if kind == "btrfs":
        return {key: value for key, value in filesystem.items() if key != "bytes_used"}
    if kind == "ufs2":
        driver = filesystem["driver"]
        process = {key: value for key, value in driver["process"].items() if key != "state"}
        return filesystem | {"driver": driver | {"process": process}}
    return filesystem


def read_tcrypt_geometry(source):
    import os
    import stat
    info = os.fstat(source)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != 512 * 1024**2:
        raise ValueError('TCRYPT geometry requires the original fixed regular image')
    # A normal VeraCrypt file reserves 128 KiB at each end of the data area.
    return {'format': 'tcrypt', 'payload_bytes': info.st_size - 256 * 1024}


def read_storage_luks_profile(source, luks_format):
    if luks_format == 'tcrypt':
        return {'format': 'tcrypt'}, read_tcrypt_geometry(source)
    if luks_format == 'luks1':
        profile = read_luks1_profile(source, cipher='aes', live_payload=True)
        return {'format': 'luks1', 'uuid': profile['uuid']}, profile
    return luks2_header_identity(source), read_luks2_profile(source)


def observe_linux_storage(request, *, allow_ufs=False, native_filesystem=None, luks_format='luks2',
                          allow_confirmed_reboot=False):
    import os
    from pathlib import Path
    import platform
    fields = {'schema','lock','image','expected_image','loop','mountpoint','expected_mount'}
    if (os.geteuid()!=0 or platform.system()!='Linux' or not isinstance(request,dict)
            or set(request) not in (fields, fields | {'filesystem'})
            or type(request['schema']) is not int or request['schema']!=1):
        raise ValueError('native storage admission requires its fixed administrator request')
    owner=guard_owner(request['lock'], allow_confirmed_reboot=allow_confirmed_reboot)
    route=linux_storage_route(request,owner,allow_ufs=allow_ufs,native_filesystem=native_filesystem)
    kind=route['type']
    require_storage_format(luks_format, native_filesystem, allow_ufs)
    if request['mountpoint']=='/':raise ValueError('native storage admission cannot select the OS root')
    descriptor=open_mount_directory(request['mountpoint'])
    source=parent=None
    try:
        mounted=linux_mount_identity(request['mountpoint'],descriptor)
        if (json_bytes(mounted)!=json_bytes(request['expected_mount'])
                or mounted['readonly'] is not False or mounted['mount_root']!='/'):
            raise ValueError('native storage mount differs from its held writable identity')
        image=Path(request['image']);parent=open_mount_directory(str(image.parent))
        source=os.open(image.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        if storage_source_record(os.fstat(source))!=request['expected_image']:
            raise ValueError('native storage source changed before mapper admission')
        header,profile=read_storage_luks_profile(source,luks_format)
        filesystem,mapper=linux_storage_mount_chain(descriptor,mounted,profile,route,luks_format=luks_format)
        if mapper['readonly'] or mapper['loop']!=request['loop']:
            raise ValueError('native filesystem backing does not match the complete writable mapper extent')
        loop_request={name:request[name] for name in ('schema','lock','image','expected_image','loop')}
        loop=observe_linux_loop(loop_request, live_payload=True, allow_confirmed_reboot=allow_confirmed_reboot)
        if mapper['bytes']>=loop['bytes'] or loop['readonly']:
            raise ValueError('native encrypted source has no complete writable payload extent')
        if storage_source_record(os.fstat(source))!=request['expected_image']:
            raise ValueError('native storage source changed after kernel loop admission')
        native_uuid = 'CRYPT-' + luks_format.upper() + '-'
        if luks_format != 'tcrypt':
            native_uuid += header['uuid'].replace('-', '') + '-'
        if mapper['uuid'] != native_uuid + mapper['name']:
            raise ValueError('native mapper does not match the encrypted image UUID and format')
        if profile.get('uuid') != header.get('uuid') or profile['payload_bytes'] != mapper['bytes']:
            raise ValueError('native mapper extent differs from the independently checked encrypted payload')
        guard_owner(request['lock'], allow_confirmed_reboot=allow_confirmed_reboot)
        current_filesystem,current_mapper=linux_storage_mount_chain(descriptor,mounted,profile,route,luks_format=luks_format)
        if (json_bytes(linux_mount_identity(request['mountpoint'],descriptor))!=json_bytes(mounted)
                or stable_linux_filesystem(kind,current_filesystem)!=stable_linux_filesystem(kind,filesystem)
                or current_mapper!=mapper
                or observe_linux_loop(loop_request,live_payload=True,allow_confirmed_reboot=allow_confirmed_reboot)!=loop
                or read_storage_luks_profile(source,luks_format)!=(header,profile)
                or storage_source_record(os.fstat(source))!=request['expected_image']
                or storage_source_record(os.stat(image.name,dir_fd=parent,follow_symlinks=False))!=request['expected_image']):
            raise ValueError('native encrypted storage chain changed during admission')
        return {'schema':1,'system':'Linux','boot':loop['boot'] if allow_confirmed_reboot else owner['boot'],'image':request['image'],
                'source':request['expected_image'],'mount':mounted,kind:filesystem,'mapper':mapper,'loop':loop,
                'header':header,'profile':profile}
    finally:
        if source is not None:os.close(source)
        if parent is not None:os.close(parent)
        os.close(descriptor)


def require_storage_format(luks_format, native_filesystem, allow_ufs):
    if luks_format == 'tcrypt' and native_filesystem in {'ufs1', 'ufs2'} and allow_ufs:
        return
    if (luks_format not in {'luks1', 'luks2', 'tcrypt'}
            or luks_format == 'tcrypt' and (allow_ufs or native_filesystem not in (None, *TCRYPT_BLOCK_FILESYSTEMS))):
        raise ValueError('native storage format is outside its frozen filesystem route')


def administrator_storage_source(*, allow_ufs=False, native_filesystem=None, luks_format='luks2',
                                 allow_confirmed_reboot=False):
    if native_filesystem not in (None, *TCRYPT_BLOCK_FILESYSTEMS, 'ufs1', 'ufs2'):
        raise ValueError("unknown native Linux storage filesystem")
    require_storage_format(luks_format, native_filesystem, allow_ufs)
    functions=[unique_object,reject_constant,json_bytes,load_json,root_path,confirmed_linux_handoff,guard_owner,open_mount_directory,
               mount_root_metadata,mount_inventory,mount_unescape,linux_mount_identity,storage_source_record,
               decode_loop_status,observe_linux_loop,decode_btrfs_identity,linux_btrfs_identity,
               luks2_header_identity,decode_luks2_copy,project_luks2_profile,read_luks2_profile,
               decode_crypt_status,linux_crypt_target,linux_mapper_identity,
               linux_storage_route,linux_storage_mount_chain,stable_linux_filesystem,read_storage_luks_profile,
               require_storage_format,observe_linux_storage]
    if luks_format == 'luks1':
        functions += [decode_luks1_profile, read_luks1_profile]
    elif luks_format == 'tcrypt':
        functions.extend((read_tcrypt_geometry, linux_tcrypt_mount_mapper))
    if allow_ufs or native_filesystem:
        functions.append(linux_profile_mapper)
    if allow_ufs:
        functions += [decode_ufs1_superblock, check_ufs1_mount, linux_ufs1_identity, *UFS2_OBSERVERS]
    if native_filesystem == "ext4":
        functions += [observe_mapper_superblock, decode_ext4_superblock, linux_ext4_identity]
    if native_filesystem == "xfs":
        functions += [observe_mapper_superblock, decode_xfs_superblock, linux_xfs_identity]
    if native_filesystem == "ntfs":
        functions += [observe_mapper_superblock, decode_ntfs_boot_sector, linux_ntfs_identity]
    if native_filesystem == "fat32":
        functions += [observe_mapper_superblock, decode_fat32_boot_sector]
    if native_filesystem == "exfat":
        functions += [observe_mapper_superblock, decode_exfat_boot_sector, linux_exfat_identity]
    if native_filesystem == 'hammer2':
        functions += [observe_mapper_superblock, hammer2_header_crc, decode_hammer2_superblock, linux_hammer2_identity]
    if native_filesystem == 'zfs':
        functions += [decode_zfs_pool, protected_zfs_tool, read_linux_zfs_pool, linux_zfs_identity]
    if native_filesystem == 'apfs':
        functions += [observe_mapper_superblock, apfs_object_checksum, decode_apfs_superblock, linux_apfs_identity]
    source='import json,os,re,stat,struct,sys\nfrom pathlib import Path\n'+f'TCRYPT_BLOCK_FILESYSTEMS = {TCRYPT_BLOCK_FILESYSTEMS!r}\n'
    if native_filesystem == 'ntfs':
        source += f'NTFS_MOUNTS = {NTFS_MOUNTS!r}\n'
    source+='\n'.join(inspect.getsource(function) for function in functions)
    source+=f'''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('storage observation request exceeds its bound')
 print(json.dumps(observe_linux_storage(load_json(raw),allow_ufs={allow_ufs!r},native_filesystem={native_filesystem!r},luks_format={luks_format!r},allow_confirmed_reboot={allow_confirmed_reboot!r}),sort_keys=True,allow_nan=False))
except BaseException as error:
 import traceback
 frame=traceback.extract_tb(error.__traceback__)[-1]
 location=dict(type=type(error).__name__,file=Path(frame.filename).name,function=frame.name,line=frame.lineno)
 print(json.dumps(dict(schema=2,state='refused',error_type=location['type'],error_location=location,
                       error='native storage observation refused'),sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('native storage observer source exceeds its bound')
    return source
