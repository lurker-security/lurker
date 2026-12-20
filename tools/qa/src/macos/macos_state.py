"""Read stable native Apple disk, snapshot, mount and image topology."""

import argparse
from pathlib import Path, PurePosixPath
import platform
import re
import subprocess
import uuid

from lurker_lab.common.records import atomic_json
from lurker_lab.common.formats.macos_images import image_inventory, native_plist, string
from lurker_lab.common.commands import native_command


DISK = re.compile(r'disk[0-9]+(?:s[0-9]+)*')


def disk_identity(value):
    if not isinstance(value, str) or DISK.fullmatch(value) is None:
        raise ValueError('native disk identifier is invalid')
    return value


def mount_identity(value):
    string(value)
    if not PurePosixPath(value).is_absolute() or str(PurePosixPath(value)) != value or '..' in PurePosixPath(value).parts:
        raise ValueError('native mount point is not a canonical complete path')
    return value


def uuid_identity(value):
    string(value)
    parsed = str(uuid.UUID(value))
    if parsed != value.lower():
        raise ValueError('native disk UUID is not canonical')
    return parsed


def disk_inventory(data):
    value = native_plist(data)
    def identities(name):
        items = value.get(name)
        if not isinstance(items, list) or not items or len(items) > 65536:
            raise ValueError('native disk inventory lacks its bounded identifier list')
        result = [disk_identity(item) for item in items]
        if len(set(result)) != len(result):
            raise ValueError('native disk inventory repeats an identifier')
        return sorted(result)
    all_disks, whole = identities('AllDisks'), identities('WholeDisks')
    if not set(whole) <= set(all_disks) or any('s' in name[4:] for name in whole):
        raise ValueError('native whole disks differ from the complete disk inventory')
    seen = set()

    def node(item, kind, depth=0):
        if not isinstance(item, dict) or depth > 4:
            raise ValueError('native disk topology is malformed or too deep')
        device = disk_identity(item.get('DeviceIdentifier'))
        if device not in all_disks or device in seen:
            raise ValueError('native disk topology repeats or invents a device')
        seen.add(device)
        result = {'DeviceIdentifier': device}
        unpartitioned = kind == 'whole' and not any(name in item for name in ('Partitions', 'APFSVolumes', 'APFSPhysicalStores'))
        for name in ('Content', 'VolumeName'):
            if name in item:
                value = item[name]
                # diskutil reports an empty partition-scheme field on a whole-device filesystem.
                result[name] = '' if name == 'Content' and value == '' and unpartitioned else string(value)
        for name in ('DiskUUID', 'VolumeUUID'):
            if name in item:
                result[name] = uuid_identity(item[name])
        if 'MountPoint' in item:
            result['MountPoint'] = mount_identity(item['MountPoint'])
        if 'OSInternal' in item:
            if type(item['OSInternal']) is not bool:
                raise ValueError('native disk internal flag is not a boolean')
            result['OSInternal'] = item['OSInternal']
        # APFS volume Size/CapacityInUse describe mutable shared usage. Keep
        # physical disk, partition and container geometry, never usage counters.
        if kind != 'APFSVolumes':
            size = item.get('Size')
            if type(size) is not int or not 0 < size < 2**64:
                raise ValueError('native disk geometry has no positive byte size')
            result['Size'] = size
        for name in ('Partitions', 'APFSVolumes'):
            if name in item:
                children = item[name]
                if not isinstance(children, list) or len(children) > 65536:
                    raise ValueError('native disk child inventory is invalid')
                result[name] = sorted((node(child, name, depth + 1) for child in children), key=lambda child: child['DeviceIdentifier'])
        if 'APFSPhysicalStores' in item:
            stores = item['APFSPhysicalStores']
            if not isinstance(stores, list) or not stores or len(stores) > 256:
                raise ValueError('native APFS container has no bounded physical stores')
            references = [disk_identity(store.get('DeviceIdentifier')) for store in stores if isinstance(store, dict)]
            if len(references) != len(stores) or len(set(references)) != len(references) or not set(references) <= set(all_disks):
                raise ValueError('native APFS physical store references are invalid')
            result['APFSPhysicalStores'] = sorted(references)
        if 'MountedSnapshots' in item:
            snapshots = item['MountedSnapshots']
            if not isinstance(snapshots, list) or len(snapshots) > 65536:
                raise ValueError('native mounted snapshot inventory is invalid')
            result['MountedSnapshots'] = []
            for snapshot in snapshots:
                if not isinstance(snapshot, dict):
                    raise ValueError('native mounted snapshot is not a record')
                identifier = disk_identity(snapshot.get('SnapshotBSD'))
                if identifier not in all_disks:
                    raise ValueError('native snapshot lacks its device identity')
                record = {'device': identifier, 'uuid': uuid_identity(snapshot.get('SnapshotUUID')),
                          'mount': mount_identity(snapshot.get('SnapshotMountPoint')), 'name': string(snapshot.get('SnapshotName'))}
                if 'Sealed' in snapshot:
                    record['sealed'] = string(snapshot['Sealed'])
                result['MountedSnapshots'].append(record)
            result['MountedSnapshots'].sort(key=lambda record: record['device'])
        return result

    roots = value.get('AllDisksAndPartitions')
    if not isinstance(roots, list) or len(roots) != len(whole):
        raise ValueError('native disk topology lacks its whole-disk roots')
    result = sorted((node(item, 'whole') for item in roots), key=lambda item: item['DeviceIdentifier'])
    if [item['DeviceIdentifier'] for item in result] != whole or seen != set(all_disks):
        raise ValueError('native disk topology does not cover its identifier inventory')
    return {'all': all_disks, 'whole': whole, 'disks': result}


def observe(journal):
    if platform.system() != 'Darwin':
        raise ValueError('this storage observer requires native macOS')
    journal = Path(journal)
    journal.mkdir(mode=0o700)
    environment = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}
    images = native_command(journal, 'images', ['/usr/bin/hdiutil', 'info', '-plist'], journal, environment, capture=True)
    disks = native_command(journal, 'disks', ['/usr/sbin/diskutil', 'list', '-plist'], journal, environment, capture=True)
    return {'schema': 1, 'valid': True, 'images': image_inventory(images), 'disks': disk_inventory(disks)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--journal', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink() or args.journal.exists() or args.journal.is_symlink():
        parser.error('native storage journal and output must be new paths')
    try:
        result, code = observe(args.journal), 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        result, code = {'schema': 1, 'valid': False, 'error': str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
