"""Bind the fixed FreeBSD smoke GELI provider to its admitted MD consumer."""


def freebsd_geli_identity(content, unit, source_bytes):
    import re
    if (not isinstance(unit, str) or re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})', unit) is None
            or type(source_bytes) is not int or source_bytes != 536870912):
        raise ValueError('FreeBSD GELI identity requires the original fixed-size MD source')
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
    expected = {'State': 'ACTIVE', 'EncryptionAlgorithm': 'AES-XTS', 'KeyLength': '256', 'Version': '7',
                'UsedKey': '0', 'Flags': 'AUTORESIZE', 'KeysAllocated': '1', 'KeysTotal': '1'}
    if (set(geom) != set(expected) | {'Crypto'} or any(geom[name] != value for name, value in expected.items())
            or geom['Crypto'] not in ('hardware', 'software', 'accelerated software')):
        raise ValueError('FreeBSD GELI provider has a different active encryption profile')
    # The native eli_mediasize reserves the final backing sector, then rounds
    # down to a complete encrypted sector. No authenticated-sector overhead is used.
    # https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/geom/eli/g_eli.h
    decrypted_bytes = (source_bytes - 512) // 4096 * 4096
    for record, name, size, sector in ((exported, provider, decrypted_bytes, 4096), (backing, unit, source_bytes, 512)):
        if set(record) != {'1. Name', 'Mediasize', 'Sectorsize', 'Mode'} or record['1. Name'] != name:
            raise ValueError('FreeBSD GELI topology does not bind one original provider and consumer')
        length = re.fullmatch(r'([1-9][0-9]{0,18})(?: \([^()\r\n]{1,64}\))?', record['Mediasize'])
        mode = re.fullmatch(r'r([0-9]{1,9})w([0-9]{1,9})e([0-9]{1,9})', record['Mode'])
        if length is None or int(length[1]) != size or record['Sectorsize'] != str(sector) or mode is None:
            raise ValueError('FreeBSD GELI provider or consumer geometry changed')
        if record is backing and any(int(mode[index]) < 1 for index in (1, 2, 3)):
            raise ValueError('FreeBSD GELI consumer lacks native read/write/exclusive access')
    return {'schema': 1, 'system': 'FreeBSD', 'provider': provider, 'path': '/dev/' + provider,
            'consumer': unit, 'bytes': decrypted_bytes, 'sector_bytes': 4096, 'source_bytes': source_bytes,
            'source_sector_bytes': 512, 'cipher': 'aes-xts', 'key_bits': 256, 'version': 7, 'used_key': 0,
            'flags': ['AUTORESIZE'], 'readonly': False, 'identity_authority': 'geom-eli-provider-consumer'}
