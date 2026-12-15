"""Identify any native MD vnode reference, including read-only or partial extents."""


def freebsd_md_backing(content, unit):
    import re
    if not isinstance(unit, str) or re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})', unit) is None:
        raise ValueError('FreeBSD MD backing inventory has an invalid unit')
    if not isinstance(content, str) or not 0 < len(content.encode('utf-8')) <= 65536:
        raise ValueError('FreeBSD MD backing inventory exceeds its bound')
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if lines[:3] != ['Geom name: ' + unit, 'Providers:', '1. Name: ' + unit]:
        raise ValueError('FreeBSD MD backing inventory has ambiguous provider ownership')
    fields = {}
    for line in lines[3:]:
        name, separator, value = line.partition(':')
        if not separator or name in fields:
            raise ValueError('FreeBSD MD backing inventory has ambiguous metadata')
        fields[name] = value.strip()
    required = {'Mediasize', 'Sectorsize', 'Mode', 'type', 'access', 'length', 'unit'}
    optional = {'ident', 'label', 'cache', 'file', 'compression', 'fwsectors', 'fwheads'}
    if (not required <= fields.keys() <= required | optional or fields['unit'] != unit[2:]
            or fields['type'] not in {'vnode', 'swap', 'malloc', 'preload', 'null'}
            or fields['access'] not in {'read-write', 'read-only'}
            or re.fullmatch(r'r[0-9]{1,9}w[0-9]{1,9}e[0-9]{1,9}', fields['Mode']) is None):
        raise ValueError('FreeBSD MD backing inventory has an unknown type or access shape')
    size = re.fullmatch(r'([1-9][0-9]{0,18})(?: \([^()\r\n]{1,64}\))?', fields['Mediasize'])
    sector = re.fullmatch(r'[1-9][0-9]{0,5}', fields['Sectorsize'])
    if (size is None or fields['length'] != size[1] or sector is None
            or not 512 <= int(sector[0]) <= 65536 or int(sector[0]) & (int(sector[0]) - 1)
            or int(size[1]) % int(sector[0])):
        raise ValueError('FreeBSD MD backing inventory has malformed geometry')
    if fields['type'] != 'vnode':
        if fields.get('ident'):
            raise ValueError('FreeBSD non-vnode MD has an unexpected vnode identity')
        return {'unit': unit, 'type': fields['type'], 'source_device': None, 'source_inode': None}
    identity = re.fullmatch(r'MD-DEV(0|[1-9][0-9]{0,19})-INO([1-9][0-9]{0,19})', fields.get('ident', ''))
    if identity is None or any(int(identity[index]) >= 2**64 for index in (1, 2)):
        raise ValueError('FreeBSD MD vnode lacks a canonical kernel backing identity')
    return {'unit': unit, 'type': 'vnode', 'source_device': int(identity[1]), 'source_inode': int(identity[2])}
