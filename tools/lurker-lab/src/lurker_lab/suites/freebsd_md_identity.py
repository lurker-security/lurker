"""Read native FreeBSD MD vnode identity without trusting its display filename."""


def freebsd_md_units(content):
    import re
    if not isinstance(content, str) or len(content.encode('utf-8')) > 65536:
        raise ValueError('FreeBSD MD unit inventory exceeds its bound')
    units = content.split()
    if (len(set(units)) != len(units)
            or any(re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})', unit) is None for unit in units)):
        raise ValueError('FreeBSD MD unit inventory has unknown or repeated units')
    return units


def freebsd_md_identity(content, unit, expected_source):
    import re
    import stat
    # The native driver derives MD-DEV/INO from the backing vnode's vattr:
    # https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/dev/md/md.c
    keys = {'device', 'inode', 'mode', 'uid', 'gid', 'links', 'bytes'}
    if (not isinstance(unit, str) or re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})', unit) is None
            or not isinstance(expected_source, dict) or set(expected_source) != keys
            or any(type(value) is not int or not 0 <= value < 2**64 for value in expected_source.values())
            or expected_source['inode'] == 0 or expected_source['links'] != 1
            or expected_source['mode'] != stat.S_IFREG | 0o600
            or not 512 <= expected_source['bytes'] < 2**63 or expected_source['bytes'] % 512):
        raise ValueError('FreeBSD MD source requires its original private regular-file identity')
    if not isinstance(content, str) or not 0 < len(content.encode('utf-8')) <= 65536:
        raise ValueError('FreeBSD MD provider observation exceeds its bound')
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if len(lines) < 3 or lines[:3] != ['Geom name: ' + unit, 'Providers:', '1. Name: ' + unit]:
        raise ValueError('FreeBSD MD provider does not identify one original unit')
    fields = {}
    for line in lines[3:]:
        name, separator, value = line.partition(':')
        if not separator or name in fields:
            raise ValueError('FreeBSD MD provider has repeated or ambiguous metadata')
        fields[name] = value.strip()
    required = {'Mediasize', 'Sectorsize', 'Mode', 'type', 'access', 'length', 'ident', 'unit'}
    optional = {'label', 'cache', 'file', 'compression', 'fwsectors', 'fwheads'}
    if not required <= fields.keys() <= required | optional:
        raise ValueError('FreeBSD MD provider metadata has an unknown shape')
    if (fields['type'] != 'vnode' or fields['access'] != 'read-write' or fields['Sectorsize'] != '512'
            or fields['length'] != str(expected_source['bytes']) or fields['unit'] != unit[2:]
            or re.fullmatch(r'r[0-9]{1,9}w[0-9]{1,9}e[0-9]{1,9}', fields['Mode']) is None):
        raise ValueError('FreeBSD MD provider access, type, or geometry changed')
    size = re.fullmatch(r'([1-9][0-9]{0,18})(?: \([^()\r\n]{1,64}\))?', fields['Mediasize'])
    identity = re.fullmatch(r'MD-DEV(0|[1-9][0-9]{0,19})-INO([1-9][0-9]{0,19})', fields['ident'])
    if (size is None or int(size[1]) != expected_source['bytes'] or identity is None
            or int(identity[1]) != expected_source['device'] or int(identity[2]) != expected_source['inode']):
        raise ValueError('FreeBSD MD kernel identity differs from the original backing file')
    return {'schema': 1, 'system': 'FreeBSD', 'unit': unit, 'path': '/dev/' + unit,
            'type': 'vnode', 'bytes': expected_source['bytes'], 'sector_bytes': 512, 'readonly': False,
            'source_device': int(identity[1]), 'source_inode': int(identity[2]), 'identity_authority': 'geom-md-vnode-ident'}
