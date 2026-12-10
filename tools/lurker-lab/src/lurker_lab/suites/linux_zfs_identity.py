"""Verify the original single-device Linux OpenZFS pool and its root dataset."""


def decode_zfs_pool(pool, provider_bytes, listing, status, datasets):
    import re

    if (not isinstance(pool, str) or re.fullmatch(r'lurker_[A-Za-z0-9_-]{1,120}', pool) is None
            or type(provider_bytes) is not int or provider_bytes <= 0
            or any(not isinstance(text, str) or not 0 < len(text) <= 16384 for text in (listing, status, datasets))):
        raise ValueError('The OpenZFS observation exceeds its fixture bounds')
    row = re.fullmatch(rf'{re.escape(pool)}\t([1-9][0-9]{{0,19}})\t([1-9][0-9]{{0,19}})\tONLINE\n', listing)
    dataset = re.fullmatch(rf'{re.escape(pool)}\t([1-9][0-9]{{0,19}})\tlegacy\tyes\n', datasets)
    if row is None or dataset is None or not 0 < int(row[2]) <= provider_bytes:
        raise ValueError('The mounted OpenZFS pool lacks the original extent or its single legacy dataset')
    if any(int(value) >= 2**64 for value in (row[1], dataset[1])):
        raise ValueError('The OpenZFS pool or dataset identity exceeds its native bounds')
    lines = [line.split() for line in status.splitlines() if line.strip()]
    if (len(lines) != 7 or lines[:5] != [['pool:', pool], ['state:', 'ONLINE'], ['config:'],
                                      ['NAME', 'STATE', 'READ', 'WRITE', 'CKSUM'], [pool, 'ONLINE', '0', '0', '0']]
            or lines[6] != ['errors:', 'No', 'known', 'data', 'errors']
            or lines[5][1:] != ['ONLINE', '0', '0', '0']
            or re.fullmatch(r'/dev/[A-Za-z0-9_/-]{1,254}', lines[5][0]) is None):
        raise ValueError('The OpenZFS pool does not contain one healthy native block device')
    return {'filesystem': 'zfs', 'pool_guid': row[1], 'dataset_guid': dataset[1],
            'filesystem_bytes': int(row[2]), 'vdev': lines[5][0]}
