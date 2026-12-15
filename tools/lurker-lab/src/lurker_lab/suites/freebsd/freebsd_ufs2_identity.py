"""Read stable FreeBSD UFS superblock facts from bounded native dumpfs output."""


def freebsd_ufs2_identity(content, provider_bytes, *, plain=False, veracrypt=False, filesystem='ufs2', partition=False):
    import re
    import sys
    expected_bytes = 536870912 if plain else 536608768 if veracrypt else 536866816
    partition_minimum, sector = (536608768, 512) if veracrypt else (536866816, 4096)
    if (filesystem not in ('ufs1', 'ufs2') or any(type(route) is not bool for route in (plain, veracrypt, partition))
            or plain and (veracrypt or partition) or type(provider_bytes) is not int
            or (not partition_minimum <= provider_bytes < 2**63 or provider_bytes % sector
                if partition else provider_bytes != expected_bytes)):
        raise ValueError('FreeBSD UFS2 identity requires the complete extent of the selected fixture')
    if not isinstance(content, str) or not 0 < len(content.encode('utf-8')) <= 65536:
        raise ValueError('FreeBSD UFS2 superblock observation exceeds its bound')
    patterns = {
        'magic': r'magic\s+19540119 \(UFS2\)',
        'superblock': r'superblock location\s+65536\s+id\s+\[ ([a-f0-9]{8}) ([a-f0-9]{8}) \]',
        'groups': r'ncg\s+([1-9][0-9]{0,8})\s+size\s+([1-9][0-9]{0,18})\s+blocks\s+([1-9][0-9]{0,18})',
        'block': r'bsize\s+([1-9][0-9]{0,8})\s+shift\s+([0-9]{1,2})\s+mask\s+0x([a-f0-9]{8})',
        'fragment': r'fsize\s+([1-9][0-9]{0,8})\s+shift\s+([0-9]{1,2})\s+mask\s+0x([a-f0-9]{8})',
        'ratio': r'frag\s+([1-9][0-9]{0,8})\s+shift\s+([0-9]{1,2})\s+fsbtodb\s+([0-9]{1,2})',
    }
    prefixes = {'magic': 'magic', 'superblock': 'superblock', 'groups': 'ncg', 'block': 'bsize',
                'fragment': 'fsize', 'ratio': 'frag'}
    if filesystem == 'ufs1':
        patterns['magic'] = r'magic\s+11954 \(UFS1\)\s+time\s+.+'
        patterns['superblock'] = r'id\s+\[ ([a-f0-9]{8}) ([a-f0-9]{8}) \]'
        prefixes['superblock'] = 'id'
    matches = {}
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    for key, pattern in patterns.items():
        selected = [line for line in lines if line.split()[0] == prefixes[key]]
        if len(selected) != 1 or (match := re.fullmatch(pattern, selected[0])) is None:
            raise ValueError('FreeBSD UFS2 superblock has missing, repeated, or malformed identity fields')
        matches[key] = match
    if lines[0].split()[0] != 'magic':
        raise ValueError('FreeBSD UFS2 superblock does not start with its format identity')
    block, fragment = (int(matches[key][1]) for key in ('block', 'fragment'))
    for key, size in (('block', block), ('fragment', fragment)):
        if size != 1 << int(matches[key][2]) or int(matches[key][3], 16) != (-size & 0xffffffff):
            raise ValueError('FreeBSD UFS2 block geometry is inconsistent')
    ratio, shift, disk_shift = (int(matches['ratio'][index]) for index in (1, 2, 3))
    groups, fragments, data_fragments = (int(matches['groups'][index]) for index in (1, 2, 3))
    # A 512-byte VeraCrypt partition can end between UFS fragments.
    trailing = provider_bytes % 4096 if partition and veracrypt else 0
    if (fragment != 4096 or block != 32768 or ratio != block // fragment or ratio != 1 << shift
            or fragment != 512 << disk_shift or fragments * fragment != provider_bytes - trailing
            or not 0 < data_fragments < fragments or not 0 < groups <= fragments):
        raise ValueError('FreeBSD UFS2 geometry differs from its fixed smoke filesystem')
    words = [int(matches['superblock'][index], 16) for index in (1, 2)]
    if any(word == 0 for word in words):
        raise ValueError('FreeBSD UFS2 requires a positive original filesystem ID')
    # FreeBSD mounts use the superblock fs_id words unless either is zero or
    # another live filesystem has the same ID. Require exact caller FSID later.
    # https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/ufs/ffs/ffs_vfsops.c
    fsid = b''.join(word.to_bytes(4, sys.byteorder) for word in words).hex()
    offset = {'superblock_offset': 65536} if filesystem == 'ufs2' else {}
    return {'schema': 1, 'system': 'FreeBSD', 'filesystem': filesystem, **offset,
            'filesystem_id': ''.join(format(word, '08x') for word in words), 'mount_id': 'fsid:' + fsid,
            'bytes': provider_bytes, 'block_bytes': block, 'fragment_bytes': fragment,
            'fragments': fragments, 'data_fragments': data_fragments, 'groups': groups,
            'identity_authority': 'native-dumpfs-superblock'}
