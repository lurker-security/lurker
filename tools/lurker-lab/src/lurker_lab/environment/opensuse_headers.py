"""Select development files for the exact running openSUSE kernel cohort."""

import re
import xml.etree.ElementTree as ET


TARGETS = {'kernel-devel', 'kernel-default-devel'}
EDITION = r'[0-9][a-zA-Z0-9.+_~:-]*'


def kernel_cohort(provides, release):
    if not re.fullmatch(r'[0-9][a-zA-Z0-9_.+-]*-default', release):
        raise ValueError('openSUSE header selection requires the native default kernel')
    lines = set(provides.splitlines())
    if 'kernel-uname-r = '+release not in lines:
        raise ValueError('openSUSE kernel package does not provide the running release')
    editions = {match[1] for line in lines if (match := re.fullmatch(r'kernel-default\(x86-64\) = ('+EDITION+r')', line))}
    sources = {match[1] for line in lines if (match := re.fullmatch(r'kernel-srchash-([a-f0-9]{40})', line))}
    if len(editions) != 1 or len(sources) != 1:
        raise ValueError('openSUSE kernel source and package identities are ambiguous')
    return {'release': release, 'edition': editions.pop(), 'source_revision': sources.pop()}


def header_plan(data, cohort):
    if not isinstance(data, str) or len(data.encode()) > 4*1024**2:
        raise ValueError('openSUSE header plan exceeds its input bound')
    root = ET.fromstring(data)
    summaries = root.findall('.//install-summary')
    if len(summaries) != 1 or summaries[0].get('need-reboot') != '0':
        raise ValueError('openSUSE header plan has no unique transaction without a reboot')
    summary = summaries[0]
    for child in summary:
        if child.tag != 'to-install' and list(child):
            raise ValueError('openSUSE header plan would change existing native packages')
    records = {}
    for item in summary.findall('./to-install/solvable'):
        name, edition, arch = (item.get(field, '') for field in ('name', 'edition', 'arch'))
        if (item.get('type') != 'package' or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9+_.-]*', name)
                or not re.fullmatch(EDITION, edition) or arch not in {'x86_64', 'noarch'} or name in records):
            raise ValueError('openSUSE header plan has an invalid or duplicate package')
        if name.startswith('kernel-') and name not in TARGETS | {'kernel-macros'}:
            raise ValueError('openSUSE header plan would install a boot kernel')
        if name in TARGETS:
            revision = re.findall(r'^GIT Revision:\s*([a-f0-9]{40})\s*$', item.findtext('description', ''), re.MULTILINE)
            if edition != cohort['edition'] or revision != [cohort['source_revision']]:
                raise ValueError('openSUSE development files do not match the running kernel source')
        records[name] = {'name': name, 'edition': edition, 'arch': arch}
    if not TARGETS <= records.keys() or not summary.get('packages-to-change', '').isdigit():
        raise ValueError('openSUSE header plan omits required development files')
    if int(summary.get('packages-to-change')) != len(records):
        raise ValueError('openSUSE header plan package count is incomplete')
    return [records[name] for name in sorted(records)]
