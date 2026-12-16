"""Observe the XFS filesystem on the admitted LUKS mapper."""

from .linux_mapper_superblock import observe_mapper_superblock


def decode_xfs_superblock(data, mapper_bytes):
    import struct
    import uuid

    # The kernel's on-disk struct xfs_dsb uses big-endian fields.
    # https://raw.githubusercontent.com/torvalds/linux/master/fs/xfs/libxfs/xfs_format.h
    if (type(data) is not bytes or len(data) != 512 or data[:4] != b"XFSB"
            or type(mapper_bytes) is not int or mapper_bytes < 512):
        raise ValueError("invalid XFS superblock or mapper geometry")
    block_bytes, blocks = struct.unpack_from(">IQ", data, 4)
    filesystem_uuid = uuid.UUID(bytes=data[32:48])
    log_start = struct.unpack_from(">Q", data, 48)[0]
    log_blocks, version, sector_bytes = struct.unpack_from(">IHH", data, 96)
    version &= 0xf
    if (version not in (4, 5) or not filesystem_uuid.int
            or not 512 <= sector_bytes <= block_bytes <= 65536
            or sector_bytes & (sector_bytes - 1) or block_bytes & (block_bytes - 1)
            or not 0 < log_blocks < blocks or data[126] != 0):
        raise ValueError("invalid XFS superblock version, block geometry, log or UUID")
    extent = blocks * block_bytes
    if extent > mapper_bytes:
        raise ValueError("XFS superblock extent exceeds the admitted mapper")
    return {"filesystem": "xfs", "filesystem_id": str(filesystem_uuid), "block_bytes": block_bytes,
            "sector_bytes": sector_bytes, "filesystem_bytes": extent, "version": version,
            "log_blocks": log_blocks, "internal_log": log_start != 0, "superblock_offset": 0}


def linux_xfs_identity(mount, mapper):
    return observe_mapper_superblock(mount, mapper, "xfs", decode_xfs_superblock, offset=0, size=512)
