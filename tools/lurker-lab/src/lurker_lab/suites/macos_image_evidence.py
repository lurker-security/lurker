"""Bind a macOS test image to its native APFS store, volume and mount."""

import struct

from lurker_lab.common.formats.macos_images import WHOLE, native_plist
from .macos_state import disk_identity, uuid_identity


NATIVE_DOS_MOUNTS = {'exfat': 'exfat', 'fat32': 'msdos'}


def native_dos_type_matches(info, filesystem):
    if filesystem not in NATIVE_DOS_MOUNTS:
        raise ValueError('Mac native disk observation requires its assigned filesystem')
    return (info.get('FilesystemType') == NATIVE_DOS_MOUNTS[filesystem]
            and (filesystem != 'fat32' or info.get('FilesystemName') == 'MS-DOS FAT32'))


def native_dos_volume_attributes(info):
    uuid = uuid_identity(info.get('VolumeUUID'))
    if not int(uuid.replace('-', ''), 16) or type(info.get('GlobalPermissionsEnabled')) is not bool:
        raise ValueError('diskutil omitted the test volume identity or permissions policy')
    return {'uuid': uuid, 'permissions': info['GlobalPermissionsEnabled']}


def disk_image_encryption(data):
    encrypted = native_plist(data).get('encrypted')
    if type(encrypted) is not bool:
        raise ValueError('hdiutil omitted the image encryption flag')
    return encrypted


def apple_image_profile(header, file_size):
    """Inspect the public v2 disk-image prefix and its one credential table row."""
    # https://docs.rs/fstool/0.4.34/fstool/block/dmg/encrypted/index.html
    if len(header) != 96 or header[:8] != b'encrcdsa':
        raise ValueError('Apple image does not begin with the encrypted v2 envelope')
    version, iv_size, mode, algorithm, key_bits = struct.unpack_from('>5I', header, 8)
    block_size, plaintext_bytes, data_offset, key_count = struct.unpack_from('>IQQI', header, 0x34)
    key_type, key_offset, key_size = struct.unpack_from('>IQQ', header, 0x4c)
    if (version, iv_size, mode, algorithm, key_bits, block_size, key_count, key_type) != (2, 16, 5, 0x80000001, 256, 512, 1, 1):
        raise ValueError('Apple image does not declare one passphrase and the AES-256 CBC profile')
    if (not 0 < key_size <= 65536 or key_offset < len(header) or key_offset + key_size > data_offset
            or not 0 < plaintext_bytes <= file_size or plaintext_bytes % block_size or data_offset % block_size
            or data_offset + plaintext_bytes > file_size):
        raise ValueError('Apple image header has inconsistent encrypted data or credential geometry')
    return {'version': version, 'cipher': 'aes-cbc', 'key_bits': key_bits, 'block_bytes': block_size,
            'credential': 'passphrase', 'key_entries': key_count}


def image_topology(inventory, before, source, *, allow_whole_store=False):
    matches = [image for image in inventory['images'] if image['image'] == source]
    if len(matches) != 1 or any(image['image'] == source for image in before['images']):
        raise ValueError('native inventory does not own one new attachment of the test image')
    devices = {item['device'].removeprefix('/dev/') for item in matches[0]['devices']}
    containers = [disk for disk in inventory['disks']['disks']
                  if devices.intersection(disk.get('APFSPhysicalStores', []))]
    if len(containers) != 1 or len(containers[0]['APFSPhysicalStores']) != 1:
        raise ValueError('test image does not own one single-store APFS container')
    container = containers[0]
    store = container['APFSPhysicalStores'][0]
    carriers = [disk for disk in inventory['disks']['disks']
                if any(part['DeviceIdentifier'] == store for part in disk.get('Partitions', []))
                or (allow_whole_store and disk['DeviceIdentifier'] == store and not any(
                    disk.get(name) for name in ('Partitions', 'APFSPhysicalStores', 'APFSVolumes')))]
    volumes = container.get('APFSVolumes', [])
    if len(carriers) != 1 or len(volumes) != 1:
        raise ValueError('test image does not contain one APFS volume on its admitted carrier')
    root, container_id, volume_id = (item['DeviceIdentifier'] for item in (carriers[0], container, volumes[0]))
    ids = {root, store, container_id, volume_id}
    if (len(ids) != (3 if root == store else 4) or root not in devices or not WHOLE.fullmatch('/dev/' + root)
            or devices.intersection(before['disks']['all']) or ids.intersection(before['disks']['all'])):
        raise ValueError('test image topology overlaps a pre-existing or ambiguous disk')
    return {'carrier': '/dev/' + root, 'store': store, 'container': container_id,
            'volume': volume_id, 'mount': volumes[0].get('MountPoint')}


def owned_whole_image_device(current, before, source, image_bytes):
    images = current['images']
    matches = [image for image in images if image['image'] == source]
    if len(matches) != 1 or [image for image in images if image['image'] != source] != before['images']:
        raise ValueError('native inventory does not contain one new attachment of the case image')
    devices = matches[0]['devices']
    if len(devices) != 1 or WHOLE.fullmatch(devices[0]['device']) is None:
        raise ValueError('the case image requires one unpartitioned virtual disk')
    device = devices[0]['device']
    identifier = device.removeprefix('/dev/')
    disks = current['disks']
    original = before['disks']
    found = [row for row in disks['disks'] if row['DeviceIdentifier'] == identifier]
    others = [row for row in disks['disks'] if row['DeviceIdentifier'] != identifier]
    if (identifier in original['all'] or len(found) != 1 or others != original['disks']
            or any(set(disks[name]) != set(original[name]) | {identifier} for name in ('all', 'whole'))
            or any(found[0].get(name) for name in ('Partitions', 'APFSVolumes', 'APFSPhysicalStores'))
            or type(image_bytes) is not int or image_bytes <= 0 or found[0].get('Size') != image_bytes):
        raise ValueError('native device is outside the original unpartitioned image attachment')
    return device


def mounted_dos_image(inventory, before, source, target, details, *, filesystem='exfat'):
    attached = [image for image in inventory['images'] if image['image'] == source]
    if len(attached) != 1 or [image for image in inventory['images'] if image['image'] != source] != before['images']:
        raise ValueError('native inventory does not contain just one new attachment of the test image')
    devices = attached[0]['devices']
    roots = [row['device'] for row in devices if WHOLE.fullmatch(row['device'])]
    mounted = [row for row in devices if row['mount'] is not None]
    if len(roots) != 1 or len(mounted) != 1 or mounted[0]['mount'] != target:
        raise ValueError('the test image lacks an isolated native mount')
    carrier, volume = roots[0], mounted[0]['device']
    parent = carrier.removeprefix('/dev/')
    ids = {row['device'].removeprefix('/dev/') for row in devices}
    if ids & set(before['disks']['all']) or any(device != parent and not device.startswith(parent + 's') for device in ids):
        raise ValueError('the test image contains a foreign native disk')
    disks = inventory['disks']
    owned = [row for row in disks['disks'] if row['DeviceIdentifier'] == parent]
    others = [row for row in disks['disks'] if row['DeviceIdentifier'] != parent]
    volume_id = volume.removeprefix('/dev/')
    if (len(owned) != 1 or others != before['disks']['disks'] or set(disks['all']) != set(before['disks']['all']) | ids
            or (volume != carrier and volume_id not in {row['DeviceIdentifier'] for row in owned[0].get('Partitions', [])})):
        raise ValueError('native volume is outside the original image attachment')
    info = native_plist(details)
    if (info.get('MountPoint') != target or info.get('DeviceNode') != volume or not native_dos_type_matches(info, filesystem)
            or info.get('WritableVolume') is not True
            or (volume != carrier and info.get('ParentWholeDisk') != parent)):
        raise ValueError('diskutil did not confirm the original writable image volume')
    return {'carrier': carrier, 'volume': volume_id, 'mount': target} | native_dos_volume_attributes(info)


def apfs_volume(data, topology, *, encrypted, locked, include_profile=False):
    containers = native_plist(data).get('Containers')
    if not isinstance(containers, list) or len(containers) != 1 or not isinstance(containers[0], dict):
        raise ValueError('diskutil returned an ambiguous test APFS container')
    container = containers[0]
    stores, volumes = container.get('PhysicalStores'), container.get('Volumes')
    if (container.get('ContainerReference') != topology['container']
            or not isinstance(stores, list) or len(stores) != 1 or not isinstance(stores[0], dict)
            or stores[0].get('DeviceIdentifier') != topology['store']
            or not isinstance(volumes, list) or len(volumes) != 1 or not isinstance(volumes[0], dict)):
        raise ValueError('diskutil APFS details changed the test image topology')
    volume = volumes[0]
    if (disk_identity(volume.get('DeviceIdentifier')) != topology['volume'] or volume.get('Roles') != []
            or volume.get('FileVault') is not encrypted or volume.get('Locked') is not locked):
        raise ValueError('test APFS volume encryption, lock or role differs from the recipe')
    result = {'uuid': uuid_identity(volume.get('APFSVolumeUUID')), 'encrypted': encrypted, 'locked': locked}
    if include_profile:
        migration = volume.get('CryptoMigrationOn')
        result['profile'] = {'encrypted': volume.get('Encryption') is True, 'locked': volume['Locked'],
                             'encryption_migration': migration if type(migration) is bool else None, 'roles': volume['Roles']}
    return result


def mounted_volume(data, topology, volume, mountpoint):
    info = native_plist(data)
    if (topology['mount'] != mountpoint or info.get('MountPoint') != mountpoint
            or info.get('DeviceNode') != '/dev/' + topology['volume']
            or info.get('APFSContainerReference') != topology['container']
            or info.get('FilesystemType') != 'apfs' or info.get('WritableVolume') is not True
            or uuid_identity(info.get('VolumeUUID')) != volume['uuid']):
        raise ValueError('mounted path is not the same writable test APFS volume')
    return topology | volume
