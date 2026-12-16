"""Bind a regular-file VeraCrypt session to its native Mac exFAT or FAT32 mount."""

from .macos_image_evidence import native_dos_type_matches, native_dos_volume_attributes
from lurker_lab.common.formats.macos_images import DEVICE, native_plist
from lurker_lab.suites.storage.veracrypt_listing import veracrypt_listing


def veracrypt_case_session(listing, before, source, target):
    selected = [row for row in listing if row['source'] == source or row.get('mount') == target]
    if len(selected) != 1 or len(listing) != len(before) + 1 or [row for row in listing if row not in selected] != before:
        raise ValueError('VeraCrypt inventory does not contain just one new test session')
    row = selected[0]
    if (row['source'] != source or DEVICE.fullmatch(row.get('device', '')) is None
            or row.get('read_only', 'No').lower() != 'no'):
        raise ValueError('VeraCrypt session does not identify this writable test source')
    return row


def mounted_dos_volume(listing, before, source, target, details, *, filesystem='exfat', include_uuid=False):
    row = veracrypt_case_session(listing, before, source, target)
    if row.get('mount') != target:
        raise ValueError('VeraCrypt session does not identify this writable test mount')
    parent = row['device']
    native = native_plist(details)
    device = native.get('DeviceNode', '')
    root = parent.removeprefix('/dev/')
    if (not isinstance(device, str) or DEVICE.fullmatch(device) is None or native.get('MountPoint') != target
            or not native_dos_type_matches(native, filesystem) or native.get('WritableVolume') is not True
            or (device != parent and (not device.startswith(parent + 's') or native.get('ParentWholeDisk') != root))):
        raise ValueError('The test mount does not belong to the writable native VeraCrypt device')
    observation = {'device': device.removeprefix('/dev/'), 'parent': root, 'mountpoint': target}
    if include_uuid:
        observation.update(native_dos_volume_attributes(native))
    return observation
