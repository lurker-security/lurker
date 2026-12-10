"""Read the identity of one fresh exFAT filesystem on the Linux mapper."""

from .linux_mapper_superblock import observe_mapper_superblock


def decode_exfat_boot_sector(data, mapper_bytes):
    import struct

    # https://learn.microsoft.com/windows/win32/fileio/exfat-specification
    if (type(data) is not bytes or len(data) != 512 or data[:11] != b'\xeb\x76\x90EXFAT   '
            or any(data[11:64]) or data[510:] != b'\x55\xaa' or type(mapper_bytes) is not int):
        raise ValueError('invalid exFAT boot sector or mapper geometry')
    sector_shift, cluster_shift, fats = data[108:111]
    revision = struct.unpack_from('<H', data, 104)[0]
    if not 9 <= sector_shift <= 12 or cluster_shift > 25 - sector_shift or fats != 1 or revision != 0x100:
        raise ValueError('unsupported exFAT sector size, geometry, or single-FAT profile')
    offset, sectors, fat_start, fat_length, heap_start, clusters, root, serial = struct.unpack_from('<QQ6I', data, 64)
    sector_bytes = 1 << sector_shift
    sectors_per_cluster = 1 << cluster_shift
    extent = sectors * sector_bytes
    if (offset or not 24 <= fat_start < heap_start or fat_start + fat_length > heap_start
            or not 1 <= clusters <= 0xfffffff5 or not 2 <= root <= clusters + 1
            or fat_length * sector_bytes < (clusters + 2) * 4 or heap_start + clusters * sectors_per_cluster > sectors
            or not 1024**2 <= extent <= mapper_bytes):
        raise ValueError('exFAT allocation tables or cluster extent differ from the original mapper')
    return {'filesystem': 'exfat', 'filesystem_id': f'{serial:08x}', 'filesystem_bytes': extent, 'sector_bytes': sector_bytes,
            'cluster_bytes': sector_bytes * sectors_per_cluster, 'clusters': clusters, 'root_cluster': root,
            'fat_count': fats, 'fat_length_sectors': fat_length, 'cluster_heap_sector': heap_start}


def linux_exfat_identity(mount, mapper):
    return observe_mapper_superblock(mount, mapper, 'exfat', decode_exfat_boot_sector, offset=0, size=512)
