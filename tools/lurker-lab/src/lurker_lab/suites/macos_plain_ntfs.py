"""Own one private unencrypted NTFS backing mounted through TT NTFS FSKit."""

import os
from pathlib import Path
import re
import stat

from lurker_lab.common.records import sha256_file
from .linux_ntfs_identity import decode_ntfs_boot_sector
from .macos_backing import IMAGE_BYTES, exact_transport
from .macos_guardian_evidence import mount_record
from .macos_image_case import DISKUTIL, HDIUTIL, image_identity
from .macos_images import WHOLE, entities, native_plist
from .macos_state import uuid_identity
from .mount_paths import mount_root_metadata, open_mount_directory


def owned_ntfs_device(current, before, source):
    images = current['images']
    matches = [image for image in images if image['image'] == source]
    if len(matches) != 1 or [image for image in images if image['image'] != source] != before['images']:
        raise ValueError('native inventory does not contain one new NTFS backing image')
    devices = matches[0]['devices']
    if len(devices) != 1 or WHOLE.fullmatch(devices[0]['device']) is None:
        raise ValueError('plain NTFS requires one unpartitioned virtual disk')
    device = devices[0]['device']
    identifier = device.removeprefix('/dev/')
    disks = current['disks']
    original = before['disks']
    found = [row for row in disks['disks'] if row['DeviceIdentifier'] == identifier]
    others = [row for row in disks['disks'] if row['DeviceIdentifier'] != identifier]
    if (identifier in original['all'] or len(found) != 1 or others != original['disks']
            or any(set(disks[name]) != set(original[name]) | {identifier} for name in ('all', 'whole'))
            or any(found[0].get(name) for name in ('Partitions', 'APFSVolumes', 'APFSPhysicalStores'))
            or found[0].get('Size') != IMAGE_BYTES):
        raise ValueError('native NTFS device is outside the original raw image attachment')
    return device


class MacPlainNTFSImage:
    def __init__(self, lifecycle, parent):
        self.lifecycle = lifecycle
        self.source = parent / 'backing.img'
        self.mountpoint = parent / 'backing'
        self.directory = self.mountpoint / 'data'
        self.source_identity = self.device = self.header = self.original = None

    def verify_source(self):
        if image_identity(self.source, os.getuid()) != self.source_identity:
            raise ValueError('plain NTFS backing changed its original image inode')

    def read_header(self):
        self.verify_source()
        descriptor = os.open(self.source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino, info.st_size) != (*self.source_identity, IMAGE_BYTES):
                raise ValueError('plain NTFS extent or original raw image identity changed')
            header = decode_ntfs_boot_sector(os.pread(descriptor, 512, 0), IMAGE_BYTES)
            self.verify_source()
            return header
        finally:
            os.close(descriptor)

    def owned_device(self, current):
        self.verify_source()
        device = owned_ntfs_device(current, self.lifecycle.before, str(self.source))
        if self.device is not None and device != self.device:
            raise ValueError('plain NTFS backing changed its original device')
        return device

    def attach(self):
        lifecycle = self.lifecycle
        plugins = lifecycle.native('ntfs-backing-fskit',
                                   ['/usr/bin/pluginkit', '-m', '-p', 'com.apple.fskit.fsmodule']).decode('utf-8')
        choices = [Path(prefix) / 'opt/ntfs-3g-mac/sbin/mkntfs' for prefix in ('/opt/homebrew', '/usr/local')]
        formatter = next((path.resolve(strict=True) for path in choices if path.is_file() and os.access(path, os.X_OK)), None)
        if formatter is None or not any(re.fullmatch(r'\s*\+\s+ch\.techtag\.ntfs\.extension\([^)]+\)\s*', line)
                                        for line in plugins.splitlines()):
            lifecycle.case.block('setup', {'capability': 'native-mac-ntfs-fskit-and-formatter'})
        digest = sha256_file(formatter)
        with self.source.open('xb') as image:
            os.fchmod(image.fileno(), 0o600)
            image.truncate(IMAGE_BYTES)
            info = os.fstat(image.fileno())
            self.source_identity = (info.st_dev, info.st_ino)
        lifecycle.native('ntfs-backing-format', [str(formatter), '-F', '-Q', '-s', '512', str(self.source)])
        if sha256_file(formatter) != digest:
            raise ValueError('NTFS backing formatter changed during the test')
        self.header = self.read_header()
        lifecycle.case.add_evidence('ntfs-backing-formatter', {'path': str(formatter), 'sha256': digest})
        self.mountpoint.mkdir(mode=0o700)
        argv = [HDIUTIL, 'attach', '-imagekey', 'diskimage-class=CRawDiskImage', '-nomount', '-nobrowse', '-plist', str(self.source)]
        devices = entities(native_plist(lifecycle.native('ntfs-backing-attach', argv))['system-entities'])
        candidate = self.owned_device(lifecycle.inventory('ntfs-backing-attached'))
        if devices != [{'device': candidate, 'mount': None}]:
            raise ValueError('hdiutil did not return the verified raw NTFS disk')
        self.device = candidate
        lifecycle.native('ntfs-backing-mount', ['/sbin/mount', '-F', '-t', 'ttntfs', self.device, str(self.mountpoint)])
        self.mounted('ntfs-backing-ready', self.device)
        self.directory.mkdir(mode=0o700)
        self.original = self.observe('ntfs-backing-created')
        return self.original

    def mounted(self, label, device, *, cleanup=False):
        lifecycle = self.lifecycle
        path = str(self.mountpoint)
        row = mount_record(lifecycle.mounts(label + '-mounts', cleanup=cleanup), path)
        details = native_plist(lifecycle.native(label + '-info', [DISKUTIL, 'info', '-plist', device], cleanup=cleanup))
        if (row is None or not row.startswith(device + ' on ' + path + ' (')
                or not exact_transport(row, 'ntfs', 'local', 'fskit')
                or details.get('DeviceNode') != device or details.get('MountPoint') != path
                or details.get('WritableVolume') is not True or details.get('DeviceBlockSize') != 512
                or details.get('Size') != IMAGE_BYTES or type(details.get('GlobalPermissionsEnabled')) is not bool):
            raise ValueError('native NTFS mount is outside the verified writable FSKit image')
        mount = lifecycle.probe.read_mount(path)
        if (mount['source'] != device or mount['filesystem'] != 'ntfs' or mount['readonly'] is not False
                or mount['root']['uid'] != os.getuid() or mount['root']['device'] == self.source.stat().st_dev):
            raise ValueError('held descriptor does not identify the original caller-owned NTFS mount')
        return {'descriptor': mount, 'uuid': uuid_identity(details.get('VolumeUUID')),
                'permissions': details['GlobalPermissionsEnabled']}

    def observe(self, label, *, cleanup=False):
        lifecycle = self.lifecycle
        device = self.owned_device(lifecycle.inventory(label + '-topology', cleanup=cleanup))
        mount = self.mounted(label, device, cleanup=cleanup)
        descriptor = open_mount_directory(str(self.directory))
        try:
            info = mount_root_metadata(os.fstat(descriptor))
            if (info != mount_root_metadata(self.directory.lstat()) or info['device'] != mount['descriptor']['root']['device']
                    or info['uid'] != os.getuid() or not stat.S_ISDIR(info['mode'])):
                raise ValueError('plain NTFS data directory does not belong to the original mount and login')
        finally:
            os.close(descriptor)
        if self.read_header() != self.header:
            raise ValueError('plain NTFS backing changed its original volume serial or geometry')
        facts = {'mount': mount, 'directory': {'path': str(self.directory), **info}, 'header': self.header}
        if self.original is not None and facts != self.original:
            raise ValueError('plain NTFS backing changed its original native identity')
        lifecycle.case.add_evidence(label + '-identity', facts)
        return facts

    def retire(self, label, *, cleanup=False):
        lifecycle = self.lifecycle
        current = lifecycle.inventory(label + '-state-before', cleanup=cleanup)
        if current == lifecycle.before:
            return True
        device = self.owned_device(current)
        path = str(self.mountpoint)
        row = mount_record(lifecycle.mounts(label + '-table-before', cleanup=cleanup), path)
        if row is not None:
            if self.original is None:
                self.mounted(label + '-partially-owned', device, cleanup=cleanup)
            else:
                self.observe(label + '-owned', cleanup=cleanup)
            lifecycle.native(label + '-unmount', ['/sbin/umount', path], cleanup=cleanup)
        after = self.owned_device(lifecycle.inventory(label + '-state-unmounted', cleanup=cleanup))
        if after != device or mount_record(lifecycle.mounts(label + '-table-unmounted', cleanup=cleanup), path) is not None:
            raise ValueError('plain NTFS volume remains mounted or changed its device before detach')
        lifecycle.native(label + '-detach', [HDIUTIL, 'detach', device], cleanup=cleanup)
        return lifecycle.detached(label + '-state-after', cleanup=cleanup)
