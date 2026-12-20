"""Bind a DragonFly UFS1 mount to its native superblock."""


def dragonfly_ufs1_identity(content, provider_bytes):
    import re
    import sys

    if (type(provider_bytes) is not int or not 0 < provider_bytes <= 0xffffffff * 512 or provider_bytes % 512
            or not isinstance(content, str) or not 0 < len(content.encode('utf-8')) <= 8 * 1024**2):
        raise ValueError('DragonFly UFS1 requires its bounded native dumpfs observation and provider extent')
    lines = content.splitlines()
    if (len(lines) < 8 or re.fullmatch(r'magic\s+11954\s+time\s+[^\r\n]+', lines[0]) is None
            or lines[2].split() != ['cylgrp', 'dynamic', 'inodes', '4.4BSD']):
        raise ValueError('DragonFly dumpfs did not identify a native UFS1 superblock')

    def match(index, pattern):
        parsed = re.fullmatch(pattern, lines[index])
        if parsed is None:
            raise ValueError('DragonFly UFS1 superblock has missing or malformed identity fields')
        return parsed.groups()

    words = [int(word, 16) for word in match(1, r'id\s+\[ ([a-f0-9]{1,8}) ([a-f0-9]{1,8}) \]')]
    groups, cylinders, fragments, data_fragments = map(int, match(
        4, r'ncg\s+([1-9][0-9]{0,8})\s+ncyl\s+([1-9][0-9]{0,8})\s+size\s+([1-9][0-9]{0,8})\s+blocks\s+([1-9][0-9]{0,8})'))
    sizes = []
    for index, label in ((5, 'bsize'), (6, 'fsize')):
        size, shift, mask = match(index, rf'{label}\s+([1-9][0-9]{{0,5}})\s+shift\s+([0-9]{{1,2}})\s+mask\s+0x([a-f0-9]{{8}})')
        size = int(size)
        if size != 1 << int(shift) or int(mask, 16) != (-size & 0xffffffff):
            raise ValueError('DragonFly UFS1 block or fragment geometry is inconsistent')
        sizes.append(size)
    block, fragment = sizes
    ratio, shift, disk_shift = map(int, match(7, r'frag\s+([1-9][0-9]?)\s+shift\s+([0-9]{1,2})\s+fsbtodb\s+([0-9]{1,2})'))
    if (not all(words) or not 512 <= fragment <= block <= 65536 or block != fragment * ratio
            or ratio != 1 << shift or fragment != 512 << disk_shift or fragments != provider_bytes // fragment
            or not groups <= cylinders <= fragments or not 0 < data_fragments < fragments):
        raise ValueError('DragonFly UFS1 filesystem identity or extent differs from its native provider')
    fsid = b''.join(word.to_bytes(4, sys.byteorder) for word in words).hex()
    return {'schema': 1, 'system': 'DragonFly', 'filesystem': 'ufs1', 'mount_id': 'fsid:' + fsid,
            'bytes': provider_bytes, 'block_bytes': block, 'fragment_bytes': fragment,
            'fragments': fragments, 'data_fragments': data_fragments, 'groups': groups}
