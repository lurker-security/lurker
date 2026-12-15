"""Match a disposable Mac data partition to a single private image."""

import hashlib
import os
from pathlib import Path
import re
import stat

from lurker_lab.common.formats.macos_images import native_plist
from .macos_state import uuid_identity
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_HEADER_REGION


PARTITION_IMAGE_BYTES = 768 * 1024**2


def macos_partition_image(inventory, before, image, *, mounted_at=None):
    matches = [item for item in inventory['images'] if item['image'] == str(image)]
    if (len(matches) != 1 or any(item['image'] == str(image) for item in before['images'])
            or [item for item in inventory['images'] if item['image'] != str(image)] != before['images']):
        raise ValueError('Mac device test requires one new attachment of its private image')
    attachment = matches[0]['devices']
    attached = {item['device'].removeprefix('/dev/') for item in attachment}
    disks, initial = inventory['disks'], before['disks']
    owned = [row for row in disks['disks'] if row['DeviceIdentifier'] in attached
             and row.get('Content') == 'GUID_partition_scheme']
    if (len(owned) != 1 or attached & set(initial['all'])
            or [row for row in disks['disks'] if row['DeviceIdentifier'] in initial['whole']] != initial['disks']):
        raise ValueError('Mac device test could not isolate its original virtual GPT disk')
    root, = owned
    whole = root['DeviceIdentifier']
    parts = root.get('Partitions', [])
    data = [part for part in parts if part.get('Content') in {'Apple_HFS', 'Apple_APFS'}]
    partition_ids = {part['DeviceIdentifier'] for part in parts}
    if (root.get('Size') != PARTITION_IMAGE_BYTES or len(data) != 1 or len(parts) not in {1, 2}
            or sum(row.get('Content') == 'EFI' for row in parts) != len(parts) - 1
            or any(not re.fullmatch(re.escape(whole) + r's[1-9][0-9]*', part['DeviceIdentifier']) for part in parts)
            or not partition_ids <= attached
            or not re.fullmatch(r'disk[0-9]+', whole)
            or any(row.get('MountPoint') != (mounted_at if row is data[0] else None) for row in (root, *parts))
            or any(item['mount'] != (mounted_at if item['device'] == '/dev/' + data[0]['DeviceIdentifier'] else None)
                   for item in attachment if item['device'].removeprefix('/dev/') in {whole, *partition_ids})):
        raise ValueError('Mac device test requires one verified data partition and at most one EFI partition')
    return {'whole': whole, 'partition': data[0]['DeviceIdentifier'], 'bytes': data[0]['Size'],
            'content': data[0]['Content'], 'siblings': [row for row in parts if row not in data]}


def macos_partition_only(inventory, before, partition, *volumes):
    """Require the original disks and only the identified fixture devices."""
    members = {partition['whole'], partition['partition'], *volumes}
    members.update(row['DeviceIdentifier'] for row in partition['siblings'])
    return set(inventory['disks']['all']) == set(before['disks']['all']) | members


def macos_partition_details(topology, parent_packet, part_packet, *, content, mounted_at=None):
    parent, part = native_plist(parent_packet), native_plist(part_packet)
    whole, identifier = topology['whole'], topology['partition']
    source = '/dev/' + identifier
    length, offset, sector = (part.get(key) for key in ('TotalSize', 'PartitionMapPartitionOffset', 'DeviceBlockSize'))
    if (parent.get('DeviceNode') != '/dev/' + whole or parent.get('DeviceIdentifier') != whole
            or parent.get('WholeDisk') is not True or parent.get('Internal') is not False
            or parent.get('VirtualOrPhysical') != 'Virtual' or parent.get('WritableMedia') is not True
            or parent.get('Content') != 'GUID_partition_scheme' or parent.get('TotalSize') != PARTITION_IMAGE_BYTES
            or part.get('DeviceNode') != source or part.get('DeviceIdentifier') != identifier
            or part.get('ParentWholeDisk') != whole or part.get('WholeDisk') is not False or part.get('Internal') is not False
            or part.get('PartitionMapPartition') is not True or part.get('WritableMedia') is not True
            or part.get('MountPoint') not in ((None, '') if mounted_at is None else (mounted_at,))
            or (mounted_at is None and part.get('Mounted') is True)
            or (mounted_at is not None and (part.get('Mounted') is not True or part.get('FilesystemType') != 'hfs'
                                            or part.get('WritableVolume') is not False or content != 'Apple_HFS'))
            or any(owner.get(key) is True for owner in (parent, part) for key in ('SystemImage', 'OSInternalMedia'))
            or part.get('Content') != content or topology['content'] != content
            or type(length) is not int or length != topology['bytes'] or length < 512 * 1024**2
            or type(sector) is not int or sector != 512 or type(offset) is not int
            or offset <= 0 or offset % sector or length % sector or offset + length > PARTITION_IMAGE_BYTES):
        raise ValueError('Mac device test requires the expected mount state and writable data partition on its original virtual disk')
    uuid = uuid_identity(part.get('DiskUUID'))
    if not int(uuid.replace('-', ''), 16):
        raise ValueError('Mac test data partition has no GPT UUID')
    return topology | {'source': source, 'uuid': uuid, 'offset': offset, 'sector_bytes': sector}


def macos_partition_node(path, *, whole=False):
    pattern = r'/dev/disk[0-9]+' if whole else r'/dev/disk[0-9]+s[1-9][0-9]*'
    if not re.fullmatch(pattern, path):
        raise ValueError('Mac virtual disk has an invalid node name')
    info = Path(path).lstat()
    if (not stat.S_ISBLK(info.st_mode)
            or not info.st_rdev or info.st_uid not in {0, os.getuid()}):
        raise ValueError('Mac test data partition lacks its original block node')
    return (info.st_dev, info.st_ino, info.st_rdev, info.st_mode, info.st_uid)


def macos_partition_headers(partition):
    """Read the two physical VeraCrypt header regions without recording their bytes."""
    path, expected = partition['source'], partition['node']
    if macos_partition_node(path) != expected:
        raise ValueError('Mac test partition changed before the VeraCrypt header read')
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        def bound():
            info = os.fstat(descriptor)
            return (info.st_dev, info.st_ino, info.st_rdev, info.st_mode, info.st_uid) == expected

        if not bound():
            raise ValueError('Mac VeraCrypt header reader opened a different partition')
        region = VERACRYPT_HEADER_REGION
        digests = {}
        for name, offset in (('primary', 0), ('backup', partition['bytes'] - region)):
            data = os.pread(descriptor, region, offset)
            if len(data) != region or data != os.pread(descriptor, region, offset):
                raise ValueError('Mac VeraCrypt partition header read was incomplete or changed')
            digests[name] = hashlib.sha256(data).hexdigest()
        if not bound() or macos_partition_node(path) != expected:
            raise ValueError('Mac test partition changed during the VeraCrypt header read')
        return digests
    finally:
        os.close(descriptor)
