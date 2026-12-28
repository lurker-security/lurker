"""Identify a fresh NTFS volume on the admitted Linux mapper."""

from .linux_mapper_superblock import observe_mapper_superblock

NTFS_MOUNTS = {'ntfs3': 'ntfs3', 'ntfs': 'ntfs', 'ntfs-3g': 'fuseblk'}


def decode_ntfs_boot_sector(data, mapper_bytes):
    import struct

    # https://github.com/torvalds/linux/blob/master/fs/ntfs3/ntfs.h
    if (type(data) is not bytes or len(data) != 512 or data[3:11] != b'NTFS    '
            or data[510:512] != b'\x55\xaa' or type(mapper_bytes) is not int):
        raise ValueError('invalid NTFS boot sector or mapper geometry')
    sector_bytes, encoded_cluster = struct.unpack_from('<HB', data, 11)
    if 0xf4 <= encoded_cluster <= 0xff:
        cluster_sectors = 1 << (256 - encoded_cluster)
    else:
        cluster_sectors = encoded_cluster
    if (sector_bytes not in {512, 1024, 2048, 4096} or not cluster_sectors
            or 0x80 < encoded_cluster < 0xf4 or cluster_sectors & (cluster_sectors - 1)
            or sector_bytes * cluster_sectors > 2 * 1024**2):
        raise ValueError('invalid NTFS sector or cluster size')
    sectors, mft, mirror = struct.unpack_from('<QQQ', data, 0x28)
    serial = struct.unpack_from('<Q', data, 0x48)[0]
    clusters = sectors // cluster_sectors
    extent = sectors * sector_bytes
    if not 0 < mft < clusters or not 0 < mirror < clusters or mft == mirror or not serial:
        raise ValueError('invalid NTFS master file table or serial number')
    if mapper_bytes - extent not in {0, sector_bytes}:
        raise ValueError('NTFS extent differs from the admitted whole mapper')
    return {'filesystem': 'ntfs', 'filesystem_id': f'{serial:016x}', 'filesystem_bytes': extent,
            'sector_bytes': sector_bytes, 'cluster_bytes': sector_bytes * cluster_sectors,
            'mft_cluster': mft, 'mft_mirror_cluster': mirror}


def linux_ntfs_identity(mount, mapper):
    filesystem = mount['filesystem']
    if filesystem not in NTFS_MOUNTS.values():
        raise ValueError('Linux NTFS requires a supported writable driver')
    if filesystem == 'fuseblk' and mount['source'] not in (mapper['path'], '/dev/mapper/' + mapper['name']):
        raise ValueError('NTFS-3G did not mount the assigned mapper')
    return observe_mapper_superblock(mount, mapper, filesystem, decode_ntfs_boot_sector, offset=0, size=512)
