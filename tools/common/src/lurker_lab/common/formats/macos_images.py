"""Validate native Apple image and volume identities without changing storage."""

from pathlib import PurePosixPath
import plistlib
import re
import uuid
from xml.parsers.expat import ExpatError


DEVICE = re.compile(r'/dev/disk[0-9]+(?:s[0-9]+)*')
WHOLE = re.compile(r'/dev/disk[0-9]+')


def native_plist(data):
    if type(data) is not bytes or not 0 < len(data) <= 16 * 1024**2:
        raise ValueError('native Apple metadata is empty or exceeds its size limit')
    try:
        value = plistlib.loads(data)
    except (plistlib.InvalidFileException, ExpatError, ValueError, OverflowError, TypeError) as error:
        raise ValueError('native Apple metadata is not one complete property list') from error
    if not isinstance(value, dict):
        raise ValueError('native Apple metadata is not a dictionary')
    return value


def string(value):
    if not isinstance(value, str) or not value or len(value) > 16384 or any(ord(char) < 32 for char in value):
        raise ValueError('native Apple identity string is empty, oversized or ambiguous')
    return value


def entities(value):
    if not isinstance(value, list) or not value or len(value) > 256:
        raise ValueError('native Apple image has no bounded device inventory')
    result, seen = [], set()
    for item in value:
        if not isinstance(item, dict):
            raise ValueError('native Apple image device is not a record')
        device = string(item.get('dev-entry'))
        if not DEVICE.fullmatch(device) or device in seen:
            raise ValueError('native Apple image device is invalid or duplicated')
        seen.add(device)
        mount = item.get('mount-point')
        if mount is not None:
            string(mount)
            if not PurePosixPath(mount).is_absolute() or str(PurePosixPath(mount)) != mount or '..' in PurePosixPath(mount).parts:
                raise ValueError('native Apple mount point is not a canonical complete path')
        result.append({'device': device, 'mount': mount})
    return sorted(result, key=lambda item: item['device'])


def image_inventory(data):
    value = native_plist(data).get('images')
    if not isinstance(value, list) or len(value) > 4096:
        raise ValueError('native Apple image inventory is absent or oversized')
    result, seen_devices = [], set()
    for item in value:
        if not isinstance(item, dict):
            raise ValueError('native Apple image is not a record')
        path = string(item.get('image-path'))
        devices = entities(item.get('system-entities'))
        if seen_devices.intersection(record['device'] for record in devices):
            raise ValueError('native Apple images claim the same device')
        seen_devices.update(record['device'] for record in devices)
        result.append({'image': path, 'devices': devices})
    return sorted(result, key=lambda item: (item['image'], item['devices'][0]['device']))


def attachment(data, mountpoint):
    devices = entities(native_plist(data).get('system-entities'))
    roots = [item['device'] for item in devices if WHOLE.fullmatch(item['device'])]
    mounted = [item for item in devices if item['mount'] is not None]
    if (len(roots) != 1 or len(mounted) != 1 or mounted[0]['mount'] != mountpoint
            or any(not (item['device'] == roots[0] or item['device'].startswith(roots[0] + 's')) for item in devices)):
        raise ValueError('native Apple attachment differs from its sole owned image and mount point')
    return {'schema': 1, 'whole': roots[0], 'volume': mounted[0]['device'], 'mount': mountpoint, 'devices': devices}


def readonly_volume(data, attached):
    value = native_plist(data)
    if (value.get('MountPoint') != attached['mount'] or value.get('DeviceNode') != attached['volume']
            or value.get('ParentWholeDisk') != attached['whole'].removeprefix('/dev/')
            or value.get('FilesystemType') != 'hfs'
            or any(value.get(key) is not False for key in ('Writable', 'WritableMedia', 'WritableVolume'))):
        raise ValueError('native Apple audit volume is not the identified read-only HFS+ image')
    identifiers = {}
    for key in ('VolumeUUID', 'DiskUUID'):
        original = string(value.get(key))
        try:
            parsed = uuid.UUID(original)
        except ValueError as error:
            raise ValueError('native Apple audit volume lacks a stable UUID') from error
        if str(parsed) != original.lower():
            raise ValueError('native Apple volume UUID is not canonical')
        identifiers[key] = str(parsed)
    return {'schema': 1, 'whole': attached['whole'], 'volume': attached['volume'], 'mount': attached['mount'],
            'filesystem': 'hfs', 'readonly': True, **identifiers}
