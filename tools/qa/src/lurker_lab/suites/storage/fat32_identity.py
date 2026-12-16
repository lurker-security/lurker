"""Read the native FAT32 volume serial and allocation geometry."""

import struct


def decode_fat32_boot_sector(packet, raw_bytes):
    # Microsoft EFI FAT32 File System Specification, version 1.03.
    if len(packet) != 512 or packet[510:] != b'\x55\xaa' or packet[82:90] != b'FAT32   ':
        raise ValueError('The decrypted image has no FAT32 boot sector')
    sector, per_cluster, reserved, fat_count, root_entries, small_total, _, small_fat = struct.unpack_from(
        '<HBHBHHBH', packet, 11)
    total, fat_sectors, _, version, root = struct.unpack_from('<IIHHI', packet, 32)
    if (sector not in {512, 1024, 2048, 4096} or per_cluster not in {1, 2, 4, 8, 16, 32, 64, 128}
            or reserved == 0 or fat_count not in {1, 2} or root_entries or small_total or small_fat or version
            or fat_sectors == 0 or total * sector > raw_bytes or packet[66] != 0x29):
        raise ValueError('The decrypted FAT32 volume geometry differs from the admitted data extent')
    clusters = (total - reserved - fat_count * fat_sectors) // per_cluster
    if not 65525 <= clusters <= 0x0fffffed or not 2 <= root <= clusters + 1 or fat_sectors * sector < 4 * (clusters + 2):
        raise ValueError('The decrypted FAT32 allocation tables or root cluster are invalid')
    return {'filesystem': 'fat32', 'filesystem_id': f'{struct.unpack_from("<I", packet, 67)[0]:08x}',
            'filesystem_bytes': total * sector, 'sector_bytes': sector, 'cluster_bytes': sector * per_cluster,
            'fat_count': fat_count, 'fat_sectors': fat_sectors, 'root_cluster': root}
