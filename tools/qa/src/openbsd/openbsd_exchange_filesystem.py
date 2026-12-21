"""Verify native OpenBSD NTFS and exFAT on an admitted disk partition."""

import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from .openbsd_crypto_devices import node_identity, raw_node
from lurker_lab.common.openbsd_guard import root_path


OPENBSD_EXCHANGE_TOOLS = {
    'ntfs': ('/usr/local/sbin/mkntfs', '/usr/local/bin/ntfs-3g'),
    'exfat': ('/usr/local/sbin/mkexfatfs', '/usr/local/sbin/mount.exfat-fuse'),
}


def require_openbsd_exchange_tools(case, filesystem):
    for tool in OPENBSD_EXCHANGE_TOOLS[filesystem]:
        try:
            # The administrator runs these tools.
            if not root_path(tool).stat().st_mode & 0o111:
                raise ValueError('The filesystem tool has no execute permission')
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-openbsd-' + filesystem + '-tools', 'path': tool})


def openbsd_exchange_extent(unit, label, container_bytes):
    if (re.fullmatch(r'(?:sd|vnd)(?:0|[1-9][0-9]{0,4})', unit) is None
            or type(container_bytes) is not int or not 64 * 1024**2 <= container_bytes < 2**63
            or container_bytes % 512 or not label.startswith(f'# /dev/r{unit}c:\n')):
        raise ValueError('OpenBSD exchange partition lacks its admitted device and extent')
    sectors = container_bytes // 512
    if (re.findall(r'^bytes/sector:[ \t]*([0-9]+)[ \t]*$', label, re.M) != ['512']
            or re.findall(r'^total sectors:[ \t]*([0-9]+)[ \t]*$', label, re.M) != [str(sectors)]):
        raise ValueError('OpenBSD exchange disklabel disagrees with its native geometry')
    rows = re.findall(r'^ +([a-p]):[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+(\S+)', label, re.M)
    if rows != [('a', str(sectors - 64), '64', 'MSDOS'), ('c', str(sectors), '0', 'unused')]:
        raise ValueError('OpenBSD exchange filesystem is outside its original terminal partition')
    return {'offset_bytes': 64 * 512, 'length_bytes': (sectors - 64) * 512, 'sector_bytes': 512}


def openbsd_exchange_writer(driver, block, mountpoint, options, native):
    heading, *rows = native(['/usr/bin/fstat', block]).splitlines()
    fields = rows[0].split() if len(rows) == 1 else []
    if (heading.split()[:4] != ['USER', 'CMD', 'PID', 'FD'] or len(fields) != 10
            or fields[:2] != ['root', Path(driver).name] or not fields[2].isascii()
            or not fields[2].isdigit() or int(fields[2]) <= 0 or fields[-3] != 'rw' or fields[-1] != block):
        raise ValueError('OpenBSD exchange filesystem does not have one native writer for its provider')
    pid = fields[2]
    argv = native(['/bin/ps', '-ww', '-p', pid, '-o', 'uid=,args=']).strip()
    if argv != ' '.join(('0', driver, '-o', options, block, mountpoint)):
        raise ValueError('OpenBSD exchange writer does not serve the assigned mountpoint')
    return int(pid)


def openbsd_exchange_filesystem(kind, block, target, owner, group, container_bytes, native):
    match = re.fullmatch(r'/dev/((?:sd|vnd)(?:0|[1-9][0-9]{0,4}))a', block)
    if kind not in OPENBSD_EXCHANGE_TOOLS or match is None or owner <= 0 or group < 0:
        raise ValueError('OpenBSD exchange observation requires an admitted filesystem and data partition')
    unit = match[1]
    driver = str(root_path(OPENBSD_EXCHANGE_TOOLS[kind][1]))
    node = Path(block).lstat()
    if not stat.S_ISBLK(node.st_mode) or node.st_uid != 0 or node.st_mode & 0o022:
        raise ValueError('OpenBSD exchange partition does not identify a protected block device')
    extent = openbsd_exchange_extent(unit, native(['/sbin/disklabel', unit]), container_bytes)
    options = f'rw,uid={owner},gid={group},umask=077'
    writer = openbsd_exchange_writer(driver, block, target, options, native)
    with raw_node('r' + unit + 'a') as (descriptor, raw):
        if os.minor(raw.st_rdev) != os.minor(node.st_rdev):
            raise ValueError('OpenBSD exchange raw node selects a different partition')
        header = os.pread(descriptor, 512, 0)
    decode = decode_ntfs_boot_sector if kind == 'ntfs' else decode_exfat_boot_sector
    filesystem = decode(header, extent['length_bytes'])
    if (filesystem['sector_bytes'] != 512 or node_identity(Path(block).lstat()) != node_identity(node)
            or openbsd_exchange_writer(driver, block, target, options, native) != writer
            or openbsd_exchange_extent(unit, native(['/sbin/disklabel', unit]), container_bytes) != extent):
        raise ValueError('OpenBSD exchange partition geometry or writer changed during observation')
    return {'filesystem': filesystem, 'partition': extent, 'writer_pid': writer, 'block_identity': list(node_identity(node))}
