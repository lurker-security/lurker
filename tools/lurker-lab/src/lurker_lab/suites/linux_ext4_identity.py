"""Observe the ext4 filesystem on the admitted LUKS mapper."""

from .linux_mapper_superblock import observe_mapper_superblock

def decode_ext4_superblock(data, mapper_bytes):
    import struct
    import uuid

    # Linux ext4 superblock layout.
    # https://www.kernel.org/doc/html/latest/filesystems/ext4/super.html
    if (type(data) is not bytes or len(data) != 1024 or data[0x38:0x3a] != b'\x53\xef'
            or type(mapper_bytes) is not int or mapper_bytes < 2048):
        raise ValueError("invalid ext4 superblock or mapper geometry")
    block_log = struct.unpack_from("<I", data, 0x18)[0]
    blocks = struct.unpack_from("<I", data, 0x04)[0]
    compat, incompat = struct.unpack_from("<II", data, 0x5c)
    if incompat & 0x80:
        blocks |= struct.unpack_from("<I", data, 0x150)[0] << 32
    filesystem_uuid = uuid.UUID(bytes=data[0x68:0x78])
    if block_log > 6 or not blocks or not filesystem_uuid.int:
        raise ValueError("invalid ext4 block size, block count or UUID")
    block_bytes = 1024 << block_log
    extent = blocks * block_bytes
    if not 2048 <= extent <= mapper_bytes:
        raise ValueError("ext4 superblock extent exceeds the admitted mapper")
    return {"filesystem": "ext4", "filesystem_id": str(filesystem_uuid), "block_bytes": block_bytes,
            "filesystem_bytes": extent, "has_journal": bool(compat & 0x4), "superblock_offset": 1024}


def linux_ext4_identity(mount, mapper):
    return observe_mapper_superblock(mount, mapper, "ext4", decode_ext4_superblock, offset=1024, size=1024)
