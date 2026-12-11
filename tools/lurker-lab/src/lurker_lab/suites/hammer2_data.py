"""Read the native HAMMER2 DATA identifiers after formatting an owned image."""

import re


HAMMER2_UUID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'


def plain_hammer2_data(formatted):
    identifiers = re.findall(r'^PFS "DATA"\n[ \t]+clid (' + HAMMER2_UUID + r')\n[ \t]+fsid (' + HAMMER2_UUID + r')$',
                             formatted, re.M)
    if len(identifiers) != 1 or not all(int(value.replace('-', ''), 16) for value in identifiers[0]):
        raise ValueError('HAMMER2 format lacks one identifiable DATA filesystem')
    cluster, filesystem = identifiers[0]
    return {'filesystem': 'hammer2', 'pfs_fsid': filesystem, 'cluster_uuid': cluster}
