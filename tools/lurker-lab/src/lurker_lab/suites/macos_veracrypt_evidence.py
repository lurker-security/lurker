"""Bind a regular-file VeraCrypt session to its native Mac exFAT mount."""

from .macos_images import DEVICE, native_plist
from .macos_state import uuid_identity
from .veracrypt_listing import veracrypt_listing


def mounted_exfat_volume(listing, before, source, target, details, *, include_uuid=False):
    selected = [row for row in listing if row['source'] == source or row.get('mount') == target]
    if len(selected) != 1 or len(listing) != len(before) + 1 or [row for row in listing if row not in selected] != before:
        raise ValueError('VeraCrypt inventory does not contain just one new test session')
    row = selected[0]
    parent = row.get('device', '')
    if (row['source'] != source or row.get('mount') != target or DEVICE.fullmatch(parent) is None
            or row.get('read_only', 'No').lower() != 'no'):
        raise ValueError('VeraCrypt session does not identify this writable test source and mount')
    native = native_plist(details)
    device = native.get('DeviceNode', '')
    root = parent.removeprefix('/dev/')
    if (not isinstance(device, str) or DEVICE.fullmatch(device) is None or native.get('MountPoint') != target
            or native.get('FilesystemType') != 'exfat' or native.get('WritableVolume') is not True
            or (device != parent and (not device.startswith(parent + 's') or native.get('ParentWholeDisk') != root))):
        raise ValueError('The test mount does not belong to the writable native VeraCrypt exFAT device')
    observation = {'device': device.removeprefix('/dev/'), 'parent': root, 'mountpoint': target}
    if include_uuid:
        if type(native.get('GlobalPermissionsEnabled')) is not bool:
            raise ValueError('native VeraCrypt exFAT mount did not report its ownership policy')
        uuid = uuid_identity(native.get('VolumeUUID'))
        if uuid == '00000000-0000-0000-0000-000000000000':
            raise ValueError('native VeraCrypt exFAT mount has a zero volume UUID')
        observation.update(uuid=uuid, permissions=native['GlobalPermissionsEnabled'])
    return observation
