"""Read the single-volume APFS container used by a native Linux test."""

from .linux_mapper_superblock import observe_mapper_superblock


def apfs_object_checksum(body):
    import struct

    modulus = 0xffffffff
    first_sum = second_sum = 0
    for value, in struct.iter_unpack('<I', body):
        first_sum = (first_sum + value) % modulus
        second_sum = (second_sum + first_sum) % modulus
    first_check = modulus - (first_sum + second_sum) % modulus
    second_check = modulus - (first_sum + first_check) % modulus
    return (second_check << 32) | first_check


def decode_apfs_superblock(packet, provider_bytes):
    import struct
    import uuid

    # https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf
    if (type(packet) is not bytes or len(packet) != 4096 or type(provider_bytes) is not int
            or packet[32:36] != b'NXSB'):
        raise ValueError('The held provider lacks an APFS container superblock')
    checksum, object_id, transaction, object_type = struct.unpack_from('<QQQI', packet)
    if (object_id != 1 or transaction <= 0 or object_type & 0xffff != 1
            or checksum != apfs_object_checksum(packet[8:])):
        raise ValueError('The APFS container superblock type or checksum differs')
    block_bytes, blocks = struct.unpack_from('<IQ', packet, 36)
    identifier = uuid.UUID(bytes=packet[72:88])
    volumes = [value for value in struct.unpack_from('<100Q', packet, 184) if value]
    if (block_bytes != len(packet) or not len(packet) < blocks * block_bytes <= provider_bytes
            or identifier.int == 0 or len(volumes) != 1):
        raise ValueError('The APFS container lacks its original single-volume geometry')
    return {'filesystem': 'apfs', 'filesystem_id': str(identifier), 'filesystem_bytes': blocks * block_bytes,
            'block_bytes': block_bytes, 'volume_object_id': volumes[0], 'superblock_offset': 0}


def linux_apfs_identity(mount, mapper):
    return observe_mapper_superblock(mount, mapper, 'apfs', decode_apfs_superblock, offset=0, size=4096)
