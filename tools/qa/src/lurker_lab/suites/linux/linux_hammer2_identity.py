"""Read the original single-volume HAMMER2 header on an admitted Linux mapper."""

import os

from .linux_mapper_superblock import observe_mapper_superblock


def hammer2_header_crc(data):
    value = 0xffffffff
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0x82f63b78 if value & 1 else 0)
    return value ^ 0xffffffff


def decode_hammer2_superblock(data, mapper_bytes):
    import struct
    import uuid

    # https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/master/sys/vfs/hammer2/hammer2_disk.h
    magic = 0x48414d3205172011
    if type(data) is not bytes or len(data) != 512 or type(mapper_bytes) is not int or mapper_bytes < 512:
        raise ValueError('invalid HAMMER2 header or mapper length')
    if int.from_bytes(data[:8], 'little') == magic:
        order, uuid_field = '<', 'bytes_le'
    elif int.from_bytes(data[:8], 'big') == magic:
        order, uuid_field = '>', 'bytes'
    else:
        raise ValueError('the original mapper lacks the HAMMER2 volume signature')
    if struct.unpack_from(order + 'I', data, 508)[0] != hammer2_header_crc(data[:508]):
        raise ValueError('the HAMMER2 header checksum does not match')
    boot_begin, boot_end, aux_begin, aux_end, volume = struct.unpack_from(order + '5Q', data, 8)
    version = struct.unpack_from(order + 'I', data, 48)[0]
    volume_id, volume_count = data[59:61]
    fsid = uuid.UUID(**{uuid_field: data[64:80]})
    total = struct.unpack_from(order + 'Q', data, 192)[0]
    single_volume = version == 1 and volume_count == 0 or version == 2 and volume_count == 1 and total == volume
    if (not single_volume or volume_id != 0 or fsid.int == 0 or volume % 65536
            or not 0 < boot_begin <= boot_end <= aux_begin <= aux_end < volume <= mapper_bytes):
        raise ValueError('invalid HAMMER2 single-volume identity or extent')
    return {'filesystem': 'hammer2', 'filesystem_id': str(fsid), 'version': version,
            'filesystem_bytes': volume, 'superblock_offset': 0}


def linux_hammer2_identity(mount, mapper):
    return observe_mapper_superblock(mount, mapper, 'hammer2', decode_hammer2_superblock, offset=0, size=512)


def hammer2_mount_matches(mount, native):
    if mount['filesystem_device'] == native['device']:
        return True
    held_device = mount['root']['device']
    return (os.major(held_device) == 0 and os.minor(held_device) > 0
            and mount['filesystem_device'] == f'0:{os.minor(held_device)}'
            and native.get('mount') == {name: mount[name] for name in ('mount_id', 'source', 'filesystem_device')})
