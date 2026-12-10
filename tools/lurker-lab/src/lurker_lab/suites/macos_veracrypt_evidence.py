"""Bind a regular-file VeraCrypt session to its native Mac exFAT mount."""

from pathlib import PurePosixPath

from .macos_images import DEVICE, native_plist


PROFILE_FIELDS = {'Type': 'type', 'Encryption Algorithm': 'cipher', 'Primary Key Size': 'primary-key-size',
                  'Secondary Key Size (XTS Mode)': 'xts-key-size', 'Block Size': 'block-size',
                  'Mode of Operation': 'mode', 'KDF': 'kdf', 'Volume Format Version': 'format-version',
                  'Embedded Backup Header': 'backup-header'}


def veracrypt_listing(exit_value, output, *, profile_source=None):
    if type(exit_value) is not int or type(output) is not bytes or len(output) > 1024**2 or b'\0' in output:
        raise ValueError('VeraCrypt inventory must be one bounded native result')
    if exit_value == 1 and output.strip() == b'Error: No volumes mounted.':
        return []
    if exit_value != 0:
        raise ValueError('VeraCrypt inventory did not complete')
    rows = []
    fields = {'Volume': 'source', 'Virtual Device': 'device', 'Mount Directory': 'mount', 'Read-Only': 'read_only'}
    for line in output.decode('utf-8', 'strict').splitlines():
        name, _, value = line.partition(': ')
        if name == 'Volume':
            rows.append({})
        if profile_source is not None and rows and rows[-1].get('source') == profile_source and name in PROFILE_FIELDS:
            public = rows[-1].setdefault('profile', {})
            field = PROFILE_FIELDS[name]
            if field in public or not value or any(ord(char) < 32 for char in value):
                raise ValueError('VeraCrypt profile contains an incomplete or repeated native field')
            public[field] = value
        if name not in fields:
            continue
        key = fields[name]
        if not rows or key in rows[-1] or not value or any(ord(char) < 32 for char in value):
            raise ValueError('VeraCrypt inventory contains an incomplete or repeated native field')
        rows[-1][key] = value
    if output.strip() and not rows:
        raise ValueError('VeraCrypt inventory does not identify any session')
    names = set()
    for row in rows:
        source = row['source']
        path = PurePosixPath(source)
        if not path.is_absolute() or '..' in path.parts or str(path) != source or source in names:
            raise ValueError('VeraCrypt inventory contains an unknown or repeated source')
        names.add(source)
    return sorted(rows, key=lambda row: row['source'])


def mounted_exfat_volume(listing, before, source, target, details):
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
    return {'device': device.removeprefix('/dev/'), 'parent': root, 'mountpoint': target}
