"""Own a disposable unencrypted APFS disk image for directory storage tests."""

import os
from pathlib import Path
import stat

from .macos_image_case import DISKUTIL, HDIUTIL, held_image_mount, image_identity
from .macos_image_evidence import apfs_volume, disk_image_encryption, image_topology, mounted_volume
from lurker_lab.common.mount_paths import mount_root_metadata


class MacPlainAPFSImage:
    def __init__(self, lifecycle, parent):
        self.lifecycle = lifecycle
        parent = Path(parent)
        self.source = parent / 'backing.dmg'
        self.mountpoint = parent / 'backing'
        self.directory = self.mountpoint / 'data'
        self.source_identity = self.original = None

    def attach(self):
        seed = self.source.with_name('apfs-seed')
        seed.mkdir(mode=0o700)
        (seed / 'data').mkdir(mode=0o700)
        lifecycle = self.lifecycle
        lifecycle.native('apfs-backing-create', [HDIUTIL, 'create', '-size', '256m', '-srcfolder', str(seed),
                         '-fs', 'APFS', '-format', 'UDRW', '-volname', 'LurkerQA', '-nospotlight', str(self.source)])
        descriptor = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size <= 0:
                raise ValueError('plain APFS backing requires a new regular file owned by the login user')
            os.fchmod(descriptor, 0o600)
            self.source_identity = (info.st_dev, info.st_ino)
            self.verify_source()
        finally:
            os.close(descriptor)
        if disk_image_encryption(lifecycle.native('apfs-backing-encryption', [HDIUTIL, 'isencrypted', '-plist', str(self.source)])):
            raise ValueError('plain APFS backing has image encryption')
        if not lifecycle.detached('apfs-backing-before-attach'):
            raise ValueError('plain APFS image creation changed the original storage inventory')
        self.mountpoint.mkdir(mode=0o700)
        lifecycle.native('apfs-backing-attach', [HDIUTIL, 'attach', '-plist', '-nobrowse', '-owners', 'on',
                                                '-mountpoint', str(self.mountpoint), str(self.source)])
        self.original = self.observe('apfs-backing-created')
        return self.original

    def verify_source(self):
        if self.source_identity != image_identity(self.source, os.getuid()):
            raise ValueError('plain APFS backing changed its original image file identity')

    def mounted(self, label, topo, *, cleanup=False):
        native = self.lifecycle.native
        details = native(label + '-apfs', [DISKUTIL, 'apfs', 'list', '-plist', topo['container']], cleanup=cleanup)
        volume = apfs_volume(details, topo, encrypted=False, locked=False, include_profile=True)
        if volume['profile']['encrypted'] or volume['profile']['encryption_migration']:
            raise ValueError('plain APFS backing volume has encryption or migration enabled')
        details = native(label + '-info', [DISKUTIL, 'info', '-plist', str(self.mountpoint)], cleanup=cleanup)
        return mounted_volume(details, topo, volume, str(self.mountpoint))

    def observe(self, label, *, cleanup=False):
        self.verify_source()
        lifecycle = self.lifecycle
        current = lifecycle.inventory(label + '-topology', cleanup=cleanup)
        topo = image_topology(current, lifecycle.before, str(self.source))
        mount = self.mounted(label, topo, cleanup=cleanup)
        with held_image_mount(str(self.mountpoint), mount['volume']) as (root_fd, device):
            data = os.open('data', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
            try:
                directory = mount_root_metadata(os.fstat(data))
                if (directory['device'] != device or directory['uid'] != os.getuid() or directory['mode'] != 0o40700
                        or mount_root_metadata(self.directory.lstat()) != directory):
                    raise ValueError('plain APFS backing directory does not belong to the assigned login or volume')
            finally:
                os.close(data)
        self.verify_source()
        observed = {'mount': mount, 'directory': {'path': str(self.directory), **directory}}
        if self.original is not None and observed != self.original:
            raise ValueError('plain APFS backing changed its original volume or data directory')
        lifecycle.case.add_evidence(label + '-identity', observed)
        return observed

    def retire(self, label, *, cleanup=False):
        lifecycle = self.lifecycle
        current = lifecycle.inventory(label + '-state-before', cleanup=cleanup)
        if current == lifecycle.before:
            return True
        self.verify_source()
        topo = image_topology(current, lifecycle.before, str(self.source))
        if self.original is not None:
            if self.observe(label + '-owned', cleanup=cleanup)['mount']['carrier'] != topo['carrier']:
                raise ValueError('plain APFS backing changed its carrier before detach')
        elif topo['mount'] is not None:
            self.mounted(label + '-partially-owned', topo, cleanup=cleanup)
        self.verify_source()
        lifecycle.native(label + '-detach', [HDIUTIL, 'detach', topo['carrier']], cleanup=cleanup)
        return lifecycle.detached(label + '-state-after', cleanup=cleanup)
