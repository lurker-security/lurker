"""Lease a private GPT data partition on a DragonFly autocloned vnode."""

import fcntl
import os
from pathlib import Path
import re
import struct
from uuid import UUID

from lurker_lab.suites.bsd.bsd_processes import active_references
from .dragonfly_partition import (HAMMER2_GPT_TYPE, SECTOR_BYTES, dragonfly_disk_output, dragonfly_gpt_partition,
                                  dragonfly_partition_identity)
from .dragonfly_partition_guard import dragonfly_partition_use
from .dragonfly_plain_hammer2 import HAMMER2_IMAGE_BYTES
from .dragonfly_state import parse_disks
from .dragonfly_vnode_identity import decode_dragonfly_vnode, dragonfly_vnode_identity, read_dragonfly_vnode
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.packages.pkg_guard import root_path


# Keep a MiB at each end for GPT headers, tables and alignment.
VIRTUAL_DISK_BYTES = HAMMER2_IMAGE_BYTES + 2 * 1024**2


class DragonFlyVirtualPartition:
    def __init__(self, journal, native, query, guard):
        self.image = journal / 'disk.img'
        self.native, self.query, self.guard = native, query, guard

    def image_record(self):
        record = storage_source_record(root_path(self.image, single=True).lstat())
        if record['mode'] != 0o100600 or record['bytes'] != VIRTUAL_DISK_BYTES:
            raise ValueError('DragonFly requires its bounded private disk image')
        return {'path': str(self.image), **record}

    def verify_image(self, original, disk=None):
        if self.image_record() != original:
            raise ValueError('DragonFly virtual disk source changed')
        # Bulk vnconfig listings can end at a missing unit. Inspect every node.
        nodes = {str(p) for p in Path('/dev').iterdir() if re.fullmatch('vn[0-9]+', p.name)}
        disks = parse_disks(dragonfly_disk_output('/sbin/sysctl', '-n', 'kern.disks'))
        kernel = {'/dev/' + name for name in disks if re.fullmatch('vn[0-9]+', name)}
        if len(nodes) > 4096 or not kernel <= nodes or disk is not None and disk not in kernel:
            raise ValueError('DragonFly virtual disk inventory is incomplete')
        bindings = set()
        for path in sorted(nodes):
            _, _, packet = read_dragonfly_vnode(path)
            _, tag, dev, ino = struct.unpack('@i1024s4xI4xQ', packet)
            if tag[0] and (tag.partition(b'\0')[0] == os.fsencode(self.image)
                           or (dev, ino) == (original['device'], original['inode'])):
                bindings.add(path)
        if bindings != (set() if disk is None else {disk}):
            raise ValueError('DragonFly virtual disk has a missing or unexpected attachment')
        if active_references([str(self.image)], self.query, product_wide=False)['processes']:
            raise ValueError('DragonFly virtual disk image is open')
        self.guard()
        if self.image_record() != original:
            raise ValueError('DragonFly virtual disk changed during inspection')

    def create(self):
        self.guard()
        with self.image.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.truncate(VIRTUAL_DISK_BYTES)
            os.fsync(stream.fileno())
            original = storage_source_record(os.fstat(stream.fileno())) | {'path': str(self.image)}
        save_record(self.image.parent / 'image.json', original)
        self.verify_image(original)
        self.native(['/sbin/gpt', 'create', str(self.image)])
        self.verify_image(original)
        self.native(['/sbin/gpt', 'add', '-i', '1', '-b', '2048', '-s', str(HAMMER2_IMAGE_BYTES // SECTOR_BYTES),
                     '-t', 'hammer2', str(self.image)])
        layout = dragonfly_disk_output('/sbin/gpt', 'show', '-g', str(self.image))
        [identity] = re.findall(r'GPT part - ([a-f0-9-]{36})$', layout, re.M)
        return self.attach(original, identity)

    def attach(self, original, identity):
        self.verify_image(original)
        if not UUID(identity).int:
            raise ValueError('DragonFly virtual disk requires a nonzero partition UUID')
        for flag, expected in (('-g', identity), ('-u', HAMMER2_GPT_TYPE)):
            layout = dragonfly_disk_output('/sbin/gpt', 'show', flag, str(self.image))
            extent = dragonfly_gpt_partition(layout, str(self.image), VIRTUAL_DISK_BYTES // SECTOR_BYTES, expected)
            if extent != (1024**2, HAMMER2_IMAGE_BYTES, 1):
                raise ValueError('DragonFly virtual GPT image has a different data partition')
        self.verify_image(original)
        # The kernel reserves the unit. Never select a free unit by name.
        unit = self.native(['/usr/sbin/vnconfig', '-c', 'vn', str(self.image)]).strip()
        return self.observe('/dev/' + unit, original, identity)

    def observe(self, disk, original, identity):
        if not re.fullmatch(r'/dev/vn(?:0|[1-9][0-9]{0,7})', disk):
            raise ValueError('DragonFly virtual disk requires one native vnode')
        self.verify_image(original, disk)
        vnode = dragonfly_vnode_identity(disk, self.image)
        partition = dragonfly_partition_identity(disk, VIRTUAL_DISK_BYTES, identity)
        if ((partition['offset_bytes'], partition['length_bytes'], partition['source']) !=
                (1024**2, HAMMER2_IMAGE_BYTES, disk + 's1')
                or vnode['rdev'] != partition['disk_node']['rdev']
                or (vnode['device'], vnode['inode']) != (original['device'], original['inode'])
                or dragonfly_vnode_identity(disk, self.image) != vnode):
            raise ValueError('DragonFly virtual GPT partition changed its backing or geometry')
        return partition | {'medium': 'virtual-disk', 'image': original}

    def retire(self, partition):
        disk, original = partition['disk'], partition['image']
        if self.observe(disk, original, partition['partition_uuid']) != partition:
            raise ValueError('DragonFly virtual disk changed before detach')
        dragonfly_partition_use(partition)
        # Bind VNIOCGET and VNIOCDETACH to the same descriptor (sys/vnioctl.h).
        self.guard()
        descriptor = os.open(disk, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            node = os.fstat(descriptor)
            if {'device': node.st_dev, 'inode': node.st_ino, 'rdev': node.st_rdev} != partition['disk_node']:
                raise ValueError('DragonFly virtual disk descriptor changed')
            packet = bytearray(struct.pack('@i1024s4xI4xQ', -1, b'', 0, 0))
            if fcntl.ioctl(descriptor, 0xc4184606, packet, True) != 0:
                raise ValueError('DragonFly virtual disk query failed')
            decode_dragonfly_vnode(packet, int(disk.removeprefix('/dev/vn')), self.image, original)
            if fcntl.ioctl(descriptor, 0xc0104601, bytearray(16), True) != 0:
                raise ValueError('DragonFly virtual disk detach failed')
        finally:
            os.close(descriptor)
        self.verify_image(original)
        self.image.unlink()
