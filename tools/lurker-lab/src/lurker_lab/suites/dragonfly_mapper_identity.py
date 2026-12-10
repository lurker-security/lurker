"""Verify the two native DragonFly LUKS1 mappings with key-free queries."""


def dragonfly_mapper_dependencies(content, devices):
    import re

    if not isinstance(content, str) or not 0 < len(content) <= 1024:
        raise ValueError('DragonFly mapper dependencies exceed their native observation bound')
    head, delimiter, tail = content.strip().partition(':')
    pair = r'\(\s*([0-9]{1,3})\s*,\s*([0-9]{1,10})\s*\)'
    expected_pairs = r'\s*'.join([pair] * len(devices))
    if (not delimiter or head.split() != [str(len(devices)), 'dependencies']
            or re.fullmatch(r'\s*' + expected_pairs, tail) is None):
        raise ValueError('DragonFly mapper dependencies do not identify the expected providers')
    observed = []
    remaining = list(devices)
    for major, minor in re.findall(pair, tail):
        major, minor = int(major), int(minor)
        # Native libdm can report zero for the major number. The complete
        # DragonFly minor cookie still identifies the backing device.
        candidates = [device for device in remaining if minor == device & 0xffff00ff
                      and major in (0, (device >> 8) & 0xff)]
        if len(candidates) != 1:
            raise ValueError('DragonFly mapper dependency changed its backing device identity')
        observed.append(candidates[0])
        remaining.remove(candidates[0])
    return sorted(observed)


def dragonfly_luks1_mappers(linear, crypt, *, original_vnode, metadata_vnode, linear_device, payload_offset, payload_bytes):
    devices = (original_vnode, metadata_vnode, linear_device)
    if (any(type(device) is not int or not 0 < device <= 0xffffffff for device in devices)
            or len(set(devices)) != len(devices)
            or any(type(size) is not int or not 0 < size < 536870912 or size % 512
                   for size in (payload_offset, payload_bytes))
            or payload_offset + payload_bytes != 536870912):
        raise ValueError('DragonFly LUKS1 mapping requires two distinct vnodes and the fixed source extent')
    metadata_sectors, payload_sectors = payload_offset // 512, payload_bytes // 512
    linear_segments = [['0', str(metadata_sectors), 'linear'],
                       [str(metadata_sectors), str(payload_sectors), 'linear']]
    crypt_segments = [['0', str(payload_sectors), 'crypt']]
    for reading, segments in ((linear, linear_segments), (crypt, crypt_segments)):
        if (not isinstance(reading, dict) or set(reading) != {'deps', 'status'}
                or not isinstance(reading['status'], str) or len(reading['status']) > 1024
                or [line.split() for line in reading['status'].splitlines()] != segments):
            raise ValueError('DragonFly LUKS1 mapping target or segment geometry changed')
    return {'linear': {'devices': dragonfly_mapper_dependencies(linear['deps'], (original_vnode, metadata_vnode)),
                       'metadata_sectors': metadata_sectors},
            'crypt': {'devices': dragonfly_mapper_dependencies(crypt['deps'], (linear_device,)),
                      'payload_sectors': payload_sectors}}
