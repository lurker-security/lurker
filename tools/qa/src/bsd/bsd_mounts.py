"""Parse native OpenBSD and NetBSD mount inventories for state comparison."""

import re


def parse_native_mounts(content, system):
    if system not in {'NetBSD', 'OpenBSD'}:
        raise ValueError('unknown BSD mount inventory format')
    filesystem = r'[A-Za-z0-9_.+-]+'
    options = r' \(([^\r\n()]*)\)'
    if system == 'NetBSD':
        filesystem = r'(?:puffs\|[A-Za-z0-9_.+@/|-]{0,25}|' + filesystem + ')'
    else:
        # OpenBSD omits the parenthesized list when it has no flags to print.
        options = r'(?:' + options + r')?'
    pattern = re.compile(r'(\S+) on (/\S*) type (' + filesystem + r')' + options)
    result, targets = [], set()
    for line in content.splitlines():
        match = pattern.fullmatch(line)
        if match is None or match[2] in targets:
            raise ValueError(f'{system} native mount inventory has an ambiguous row or duplicate target')
        flags = match[4].split(', ') if match[4] else []
        if len(flags) != len(set(flags)) or any(not value or any(ord(char) < 32 for char in value) for value in flags):
            raise ValueError(f'{system} native mount inventory has an invalid flag set')
        targets.add(match[2])
        result.append({'source': match[1], 'target': match[2], 'type': match[3], 'flags': sorted(flags)})
    if not result or '/' not in targets:
        raise ValueError(f'{system} native mount inventory omits the system root')
    return sorted(result, key=lambda row: row['target'])
