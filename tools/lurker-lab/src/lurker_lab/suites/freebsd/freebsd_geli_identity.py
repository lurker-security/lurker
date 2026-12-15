"""Bind a FreeBSD GELI provider to its admitted storage consumer."""


def freebsd_geli_identity(content, unit, source_bytes, *, partition=False, encrypted_sector_bytes=None):
    import re

    name = r'[A-Za-z][A-Za-z0-9_.-]{0,63}' if partition else r'md(?:0|[1-9][0-9]{0,7})'
    if encrypted_sector_bytes is None:
        encrypted_sector_bytes = 512 if partition else 4096
    if (type(partition) is not bool or not isinstance(unit, str) or re.fullmatch(name, unit) is None
            or type(encrypted_sector_bytes) is not int or encrypted_sector_bytes not in {512, 4096}
            or type(source_bytes) is not int or not encrypted_sector_bytes + 512 <= source_bytes < 2**63
            or source_bytes % 512 or not partition and (source_bytes != 536870912 or encrypted_sector_bytes != 4096)):
        raise ValueError('FreeBSD GELI identity requires the original admitted source and extent')
    if not isinstance(content, str) or not 0 < len(content.encode('utf-8')) <= 65536:
        raise ValueError('FreeBSD GELI observation exceeds its bound')
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    provider = unit + '.eli'
    if not lines or lines[0] != 'Geom name: ' + provider:
        raise ValueError('FreeBSD GELI observation names a different geom')
    sections = {'geom': {}, 'provider': {}, 'consumer': {}}
    section = 'geom'
    for line in lines[1:]:
        if line in ('Providers:', 'Consumers:'):
            next_section = {'Providers:': 'provider', 'Consumers:': 'consumer'}[line]
            if (section, next_section) not in (('geom', 'provider'), ('provider', 'consumer')):
                raise ValueError('FreeBSD GELI topology has ambiguous sections')
            section = next_section
            continue
        name, separator, value = line.partition(':')
        if not separator or name in sections[section]:
            raise ValueError('FreeBSD GELI topology has ambiguous metadata')
        sections[section][name] = value.strip()
    geom, exported, backing = (sections[name] for name in ('geom', 'provider', 'consumer'))
    # GELI reserves the last backing sector and selects a data key every 2^20 encrypted sectors.
    # https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/geom/eli/g_eli_key_cache.c
    decrypted_bytes = (source_bytes - 512) // encrypted_sector_bytes * encrypted_sector_bytes
    data_keys = (decrypted_bytes - 1) // (encrypted_sector_bytes << 20) + 1
    expected = {'State': 'ACTIVE', 'EncryptionAlgorithm': 'AES-XTS', 'KeyLength': '256', 'Version': '7',
                'UsedKey': '0', 'Flags': 'AUTORESIZE', 'KeysTotal': str(data_keys)}
    cached = geom.get('KeysAllocated', '')
    if (set(geom) != set(expected) | {'Crypto', 'KeysAllocated'} or any(geom[name] != value for name, value in expected.items())
            or re.fullmatch(r'0|[1-9][0-9]{0,18}', cached) is None or int(cached) > data_keys
            or geom['Crypto'] not in ('hardware', 'software', 'accelerated software')):
        raise ValueError('FreeBSD GELI provider has a different active encryption profile')
    for record, name, size, sector in ((exported, provider, decrypted_bytes, encrypted_sector_bytes),
                                       (backing, unit, source_bytes, 512)):
        required = {'1. Name', 'Mediasize', 'Sectorsize', 'Mode'}
        stripes = {'Stripesize', 'Stripeoffset'}
        if set(record) not in (required, required | stripes) or record['1. Name'] != name:
            raise ValueError('FreeBSD GELI topology does not bind one original provider and consumer')
        if stripes <= record.keys() and any(re.fullmatch(r'0|[1-9][0-9]{0,18}', record[field]) is None
                                            or int(record[field]) % sector for field in stripes):
            raise ValueError('FreeBSD GELI stripe values are outside native sector geometry')
        length = re.fullmatch(r'([1-9][0-9]{0,18})(?: \([^()\r\n]{1,64}\))?', record['Mediasize'])
        mode = re.fullmatch(r'r([0-9]{1,9})w([0-9]{1,9})e([0-9]{1,9})', record['Mode'])
        if length is None or int(length[1]) != size or record['Sectorsize'] != str(sector) or mode is None:
            raise ValueError('FreeBSD GELI provider or consumer geometry changed')
        if record is backing and any(int(mode[index]) < 1 for index in (1, 2, 3)):
            raise ValueError('FreeBSD GELI consumer lacks native read/write/exclusive access')
    return {'schema': 1, 'system': 'FreeBSD', 'provider': provider, 'path': '/dev/' + provider,
            'consumer': unit, 'bytes': decrypted_bytes, 'sector_bytes': encrypted_sector_bytes, 'source_bytes': source_bytes,
            'source_sector_bytes': 512, 'cipher': 'aes-xts', 'key_bits': 256, 'version': 7, 'used_key': 0,
            'flags': ['AUTORESIZE'], 'readonly': False, 'identity_authority': 'geom-eli-provider-consumer'}
