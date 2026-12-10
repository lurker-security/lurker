"""Read the native single-device Btrfs identity independently of mountinfo devices."""


def decode_btrfs_identity(filesystem, device, *, expected_loop=None):
    import re
    import struct
    import uuid
    if (type(filesystem) not in {bytes,bytearray} or len(filesystem)!=1024
            or type(device) not in {bytes,bytearray} or len(device)!=4096):
        raise ValueError('native Btrfs observation has an unknown ABI')
    maximum,count,fsid,nodesize,sectorsize=struct.unpack_from('=QQ16sII',filesystem)
    identifier,device_uuid,used,total=struct.unpack_from('=Q16sQQ',device)
    device_fsid=bytes(device[40:56])  # Added in Linux 6.3; earlier kernels leave zeros.
    if (maximum!=1 or count!=1 or identifier!=1 or not any(fsid) or not any(device_uuid)
            or (any(device_fsid) and device_fsid!=fsid)
            or sectorsize not in {4096,8192,16384,32768,65536}
            or nodesize not in {4096,8192,16384,32768,65536} or nodesize<sectorsize
            or total<16*1024*1024 or total%sectorsize or used>total):
        raise ValueError('native Btrfs identity is not the default single-device filesystem')
    raw=bytes(device[3072:4096])
    if b'\0' not in raw:raise ValueError('native Btrfs device path is not terminated')
    path=raw.split(b'\0',1)[0].decode('utf-8','strict')
    if expected_loop is None:
        if re.fullmatch(r'/dev/(?:dm-[0-9]+|mapper/[A-Za-z0-9][A-Za-z0-9_.+-]{0,126})',path) is None:
            raise ValueError('native Btrfs device is not a whole mapper node')
    elif path != expected_loop or re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})', path) is None:
        raise ValueError('native Btrfs device is not the assigned whole loop node')
    return {'schema':1,'filesystem':'btrfs','filesystem_uuid':str(uuid.UUID(bytes=fsid)),
            'device_id':identifier,'device_uuid':str(uuid.UUID(bytes=device_uuid)),
            'device_path':path,'device_bytes':total,'bytes_used':used,'nodesize':nodesize,'sectorsize':sectorsize}


def linux_btrfs_identity(descriptor, *, expected_loop=None):
    import fcntl
    import os
    import platform
    import stat
    import struct
    if (platform.system()!='Linux' or os.geteuid()!=0 or struct.calcsize('P')!=8
            or type(descriptor) is not int or descriptor<3 or not stat.S_ISDIR(os.fstat(descriptor).st_mode)):
        raise ValueError('native Btrfs backing observation requires its administrator directory descriptor')
    filesystem=bytearray(1024)
    fcntl.ioctl(descriptor,0x8400941f,filesystem,True)  # BTRFS_IOC_FS_INFO, all input flags zero.
    device=bytearray(4096)
    struct.pack_into('=Q',device,0,1)
    fcntl.ioctl(descriptor,0xd000941e,device,True)  # BTRFS_IOC_DEV_INFO, device ID 1.
    return decode_btrfs_identity(filesystem,device,expected_loop=expected_loop)
