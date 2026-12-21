"""Read the native backing identity for an installed CGD file fixture."""

import fcntl
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess

from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.suites.storage.fat32_identity import decode_fat32_boot_sector
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from .netbsd_ffs_identity import ffs_mount_record, ffs_superblock_identity
from .netbsd_guard import root_path
from .netbsd_zfs_backing import netbsd_cgd_zfs_device, netbsd_zfs_identity


CGD_DISKLABEL_MOUNTS = {'ntfs': 'puffs|perfuse|fuseblk', 'fat32': 'msdos', 'hammer2': 'hammer2',
                       'ext4': 'puffs', 'exfat': 'puffs', 'zfs': 'zfs'}
CGD_REFUSE_FILESYSTEMS = ('ext4', 'exfat')
CGD_EXTENT_CHECK_FILESYSTEMS = ('ntfs', 'zfs', *CGD_REFUSE_FILESYSTEMS)
CGD_HAMMER2_FILE_MIB = 1032
CGD_HAMMER2_MIN_BYTES = 1025 * 1024**2
NETBSD_HAMMER2_TOOLS = ('/usr/pkg/sbin/newfs_hammer2', '/usr/pkg/sbin/mount_hammer2', '/usr/pkg/sbin/hammer2')
NETBSD_EXT4_TOOLS = ('/usr/pkg/sbin/mke2fs', '/usr/pkg/bin/fuse-ext2')
NETBSD_EXFAT_TOOLS = ('/usr/pkg/sbin/mkexfatfs', '/usr/pkg/sbin/exfatfsck', '/usr/pkg/sbin/mount.exfat-fuse')
NETBSD_CGD_ZFS_TOOLS = ('/sbin/zpool', '/sbin/zfs', '/sbin/mount_zfs', '/usr/sbin/zdb')


def require_netbsd_cgd_tools(case, filesystem):
    tools = {'hammer2': NETBSD_HAMMER2_TOOLS, 'ext4': NETBSD_EXT4_TOOLS, 'exfat': NETBSD_EXFAT_TOOLS,
             'zfs': NETBSD_CGD_ZFS_TOOLS}[filesystem]
    try:
        for tool in map(Path, tools):
            root_path(tool.parent, True)
            if not os.access(root_path(tool.resolve(strict=True)), os.X_OK):
                raise ValueError(f'NetBSD {filesystem} requires executable native tools')
        if filesystem in {'zfs', 'hammer2'}:
            result = subprocess.run([root_path('/sbin/modstat')], stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=10, env={'LC_ALL': 'C'})
            if result.returncode or result.stderr or not re.search(b'^' + filesystem.encode() + rb'\s+vfs\s', result.stdout, re.M):
                raise ValueError(f'NetBSD requires the loaded {filesystem} filesystem module')
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        case.block('setup', {'capability': f'netbsd.{filesystem}-tools', 'problem': str(error)})


def cgd_backing_unit(output, unit):
    if not isinstance(unit, str) or not re.fullmatch(r"cgd(?:0|[1-9][0-9]{0,4})", unit):
        raise ValueError("CGD query requires one native unit")
    match = re.fullmatch(re.escape(unit) + r": (vnd(?:0|[1-9][0-9]{0,4}))(d?) aes-xts *\n", output)
    if match is None:
        raise ValueError("CGD query does not bind this AES-XTS mapping to a vnode disk")
    if not match[2]:
        # devname(3) may report the same whole-disk node without the partition suffix.
        nodes = [Path("/dev", match[1] + suffix).lstat() for suffix in ("", "d")]
        if (not all(stat.S_ISBLK(node.st_mode) and node.st_uid == 0 for node in nodes)
                or nodes[0].st_rdev != nodes[1].st_rdev):
            raise ValueError("CGD alias differs from the whole vnode disk")
    return match[1]


def vnode_backing_identity(unit):
    """Read VNDIOCGET from the protected raw vnode node without attaching it."""
    if (platform.system() != "NetBSD" or platform.machine() not in {"amd64", "x86_64"}
            or os.geteuid() != 0 or not isinstance(unit, str)
            or not re.fullmatch(r"vnd(?:0|[1-9][0-9]{0,4})", unit)):
        raise ValueError("vnode identity requires one native NetBSD amd64 vnode unit and root")
    # NetBSD <dev/vndvar.h> and <sys/ioccom.h>. The amd64 layout has a
    # four-byte unit followed by aligned 64-bit dev_t and ino_t fields.
    layout = struct.Struct("@i4xQQ")
    query = 0xC0000000 | (layout.size << 16) | (ord("F") << 8) | 3
    number = int(unit[3:])
    data = bytearray(layout.pack(number, 0, 0))
    path = Path("/dev") / ("r" + unit + "d")
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0:
            raise ValueError("vnode observation did not open a native root-owned raw node")
        fcntl.ioctl(descriptor, query, data)
        selected, device, inode = layout.unpack(data)
        if selected != number or inode <= 0:
            raise ValueError("vnode unit has no backing inode or changed during observation")
        current = path.lstat()
        if ((current.st_dev, current.st_ino, current.st_mode, current.st_uid, current.st_rdev)
                != (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_rdev)):
            raise ValueError("vnode device node changed during observation")
    finally:
        os.close(descriptor)
    return {"unit": unit, "source_device": device, "source_inode": inode, "authority": "VNDIOCGET"}


def cgd_source_chain(output, unit, source):
    vnode = vnode_backing_identity(cgd_backing_unit(output, unit))
    if (vnode["source_device"], vnode["source_inode"]) != (source["device"], source["inode"]):
        raise ValueError("CGD vnode is bound to a different source image")
    return {"unit": unit, "path": "/dev/" + unit + "d", "cipher": "aes-xts", "backing": vnode}


def cgd_mount_names(unit, filesystem, pool=None):
    device = '/dev/' + unit + ('a' if filesystem in CGD_DISKLABEL_MOUNTS else 'd')
    if filesystem == 'zfs':
        provider, _ = netbsd_cgd_zfs_device(pool)
        if str(provider) != device:
            raise ValueError('NetBSD ZFS pool imports a different CGD slice')
        return pool, 'zfs'
    if filesystem in CGD_REFUSE_FILESYSTEMS:
        return '/dev/puffs', 'puffs|' + device
    source = device + '@DATA' if filesystem == 'hammer2' else device
    return source, CGD_DISKLABEL_MOUNTS.get(filesystem, 'ffs')


def disklabel_mount_record(rows, descriptor, filesystem, unit):
    expected_source, expected_type = cgd_mount_names(unit, filesystem, descriptor['source'] if filesystem == 'zfs' else None)
    matches = [row for row in rows if row["target"] == descriptor["mountpoint"]]
    if (descriptor["system"] != "NetBSD" or descriptor["filesystem"] != expected_type
            or descriptor['source'] != expected_source or descriptor["fsid_authority"] != "descriptor"
            or descriptor["readonly"] is not False
            or len(matches) != 1):
        raise ValueError(f'The held NetBSD directory does not identify a writable {filesystem.upper()} mount')
    mounted = matches[0]
    related = [row for row in rows if row['source'] == expected_source
               and (filesystem not in CGD_REFUSE_FILESYSTEMS or row['type'] == expected_type)]
    if (mounted["type"] != expected_type or mounted["source"] != expected_source
            or "read-only" in mounted["flags"] or related != [mounted]):
        raise ValueError(f'Native mount does not identify one writable {filesystem.upper()} partition')
    return mounted


def cgd_slice_extent(raw, provider_bytes, label_type, output):
    whole = raw[:-1] + 'd'
    label = output(['/sbin/disklabel', whole])
    sectors = provider_bytes // 512
    if (not label.startswith(f'# {whole}:\n') or re.findall(r'^bytes/sector: ([0-9]+)$', label, re.M) != ['512']
            or re.findall(r'^total sectors: ([0-9]+)$', label, re.M) != [str(sectors)]
            or re.findall(r'^ a:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+' + re.escape(label_type) + r'(?:[ \t]|$)', label, re.M)
            != [(str(sectors - 2048), '2048')]
            or re.findall(r'^ d:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+unused(?:[ \t]|$)', label, re.M)
            != [(str(sectors), '0')]):
        raise ValueError('NetBSD requires the original bounded CGD disklabel slice')
    return (sectors - 2048) * 512


def cgd_hammer2_identity(boot, raw, provider_bytes, mountpoint, output):
    if provider_bytes < CGD_HAMMER2_MIN_BYTES:
        raise ValueError('NetBSD HAMMER2 CGD provider needs at least 1025 MiB')
    if len(boot) != 512 or int.from_bytes(boot[:8], 'little') not in {0x48414D3205172011, 0x11201705324D4148}:
        raise ValueError('NetBSD CGD slice lacks the native HAMMER2 volume signature')
    slice_bytes = cgd_slice_extent(raw, provider_bytes, 'unknown', output)
    tool = ['/usr/pkg/sbin/hammer2', '-s', mountpoint]
    identifiers = {field: output([*tool, command, 'DATA']).strip() for field, command in
                   (('filesystem_id', 'pfs-fsid'), ('cluster_uuid', 'pfs-clid'))}
    if any(re.fullmatch(HAMMER2_UUID, value) is None or not int(value.replace('-', ''), 16)
           for value in identifiers.values()):
        raise ValueError('NetBSD HAMMER2 DATA lacks its filesystem or cluster UUID')
    return {'filesystem': 'hammer2', 'slice_bytes': slice_bytes, **identifiers}


def cgd_ext4_identity(data, raw, provider_bytes, output):
    slice_bytes = cgd_slice_extent(raw, provider_bytes, 'Linux Ext2', output)
    facts = decode_ext4_superblock(data, provider_bytes)
    if (not data[0x60] & 0x40 or data[0x60] & 0x80 or int.from_bytes(data[0x64:0x68], 'little') & 0x400
            or int.from_bytes(data[0x5c:0x60], 'little') & 0x1000 or not facts['has_journal']
            or facts['block_bytes'] not in {1024, 2048, 4096}):
        raise ValueError('NetBSD ext4 differs from the native writable feature profile')
    return facts | {'slice_bytes': slice_bytes,
                    'within_slice': 0 <= slice_bytes - facts['filesystem_bytes'] < facts['block_bytes']}


def cgd_partition_identity(raw, raw_info, provider_bytes, filesystem, *, mountpoint=None, output=None, pool=None):
    if (filesystem not in CGD_DISKLABEL_MOUNTS or type(provider_bytes) is not int
            or not 64 * 1024**2 <= provider_bytes <= 0xffffffff * 512 or provider_bytes % 512
            or not stat.S_ISCHR(raw_info.st_mode) or raw_info.st_uid != 0 or raw_info.st_mode & 0o022
            or re.fullmatch(r'/dev/rcgd(?:0|[1-9][0-9]{0,4})a', raw) is None):
        raise ValueError('NetBSD CGD requires the original raw slice and a bounded 512-byte provider extent')
    descriptor = os.open(raw, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        held = os.fstat(descriptor)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_rdev')
        expected = tuple(getattr(raw_info, name) for name in fields)
        if tuple(getattr(held, name) for name in fields) != expected:
            raise ValueError('NetBSD CGD raw device changed before the boot sector read')
        # The CGD disklabel reserves the first 2048 sectors outside the data slice.
        slice_bytes = provider_bytes - 2048 * 512
        if filesystem == 'ext4':
            facts = cgd_ext4_identity(os.pread(descriptor, 1024, 1024), raw, provider_bytes, output)
        elif filesystem == 'exfat':
            slice_bytes = cgd_slice_extent(raw, provider_bytes, 'unknown', output)
            facts = decode_exfat_boot_sector(os.pread(descriptor, 512, 0), provider_bytes)
            if facts['sector_bytes'] != 512:
                raise ValueError('NetBSD exFAT requires the original 512-byte CGD slice')
            facts.update(slice_bytes=slice_bytes, within_slice=facts['filesystem_bytes'] <= slice_bytes)
        elif filesystem == 'ntfs':
            boot = os.pread(descriptor, 512, 0)
            # Keep the proven mount identity for normal close if the positive extent check fails.
            declared_bytes = int.from_bytes(boot[40:48], 'little') * 512
            facts = decode_ntfs_boot_sector(boot, declared_bytes)
            if facts['sector_bytes'] != 512 or declared_bytes > provider_bytes:
                raise ValueError('NetBSD CGD NTFS exceeds the admitted provider geometry')
            facts.update(slice_bytes=slice_bytes, within_slice=slice_bytes - declared_bytes in {0, 512})
        elif filesystem == 'hammer2':
            facts = cgd_hammer2_identity(os.pread(descriptor, 512, 0), raw, provider_bytes, mountpoint, output)
        elif filesystem == 'zfs':
            slice_bytes = cgd_slice_extent(raw, provider_bytes, 'ZFS', output)
            provider, link = netbsd_cgd_zfs_device(pool)
            if '/dev/r' + provider.name != raw:
                raise ValueError('NetBSD ZFS pool imports a different CGD slice')
            facts = netbsd_zfs_identity(pool, provider_bytes, (provider.name, str(provider), str(link)), output, mounted=True)
            if netbsd_cgd_zfs_device(pool) != (provider, link):
                raise ValueError('NetBSD ZFS import link changed during observation')
            facts.update(filesystem_id=f"{int(facts['pool_guid']):016x}{int(facts['dataset_guid']):016x}",
                         pool=pool, slice_bytes=slice_bytes, within_slice=facts['filesystem_bytes'] <= slice_bytes)
        else:
            facts = decode_fat32_boot_sector(os.pread(descriptor, 512, 0), slice_bytes)
        if not int(facts['filesystem_id'].replace('-', ''), 16):
            raise ValueError('NetBSD CGD data slice has no filesystem serial')
        if tuple(getattr(Path(raw).lstat(), name) for name in fields) != expected:
            raise ValueError('NetBSD CGD raw device changed during the boot sector read')
        return facts | {'raw_partition': raw, 'type': filesystem}
    finally:
        os.close(descriptor)


def observe_mounted_cgd(claim, descriptor, query, *, filesystem="ffs", boot=None):
    """Bind the caller descriptor and native mount to the original CGD vnode file."""
    if filesystem not in {'ffs', 'ufs1', *CGD_DISKLABEL_MOUNTS}:
        raise ValueError("NetBSD fixture requires its planned inner filesystem")
    if descriptor["mountpoint"] != claim["mountpoint"]:
        raise ValueError("NetBSD caller descriptor changed the original fixture path")
    is_ffs = filesystem in {"ffs", "ufs1"}
    partition = "d" if is_ffs else "a"
    refuse = filesystem in CGD_REFUSE_FILESYSTEMS
    prefix = r'puffs\|/dev/' if refuse else '/dev/'
    suffix = '@DATA' if filesystem == 'hammer2' else ''
    pool = descriptor['source'] if filesystem == 'zfs' else None
    native_name = str(netbsd_cgd_zfs_device(pool)[0]) if pool is not None else (
        descriptor['filesystem'] if refuse else descriptor['source'])
    match = re.fullmatch(prefix + r"(cgd(?:0|[1-9][0-9]{0,4}))" + partition + suffix, native_name)
    if match is None:
        raise ValueError("NetBSD caller descriptor does not name a native CGD file mapping")
    unit = match[1]
    raw = "/dev/r" + unit + partition
    mount = root_path("/sbin/mount")
    cgdconfig = root_path("/sbin/cgdconfig")

    def observe(argv):
        root_path(argv[0])
        result = query(argv)
        if result["exit"] != 0 or result["stderr"]:
            raise ValueError("Native NetBSD source observation did not complete successfully")
        return result["stdout"]

    def mount_row():
        rows = parse_native_mounts(observe([str(mount)]), "NetBSD")
        return ffs_mount_record(rows, descriptor) if is_ffs else disklabel_mount_record(rows, descriptor, filesystem, unit)

    def cgd_chain():
        return cgd_source_chain(observe([str(cgdconfig), "-lv", unit]), unit, claim["source"])

    original_mount, original_cgd = mount_row(), cgd_chain()
    block = Path('/dev/' + unit + partition).lstat()
    raw_info = Path(raw).lstat()
    if (not stat.S_ISBLK(block.st_mode) or not stat.S_ISCHR(raw_info.st_mode)
            or block.st_uid != 0 or raw_info.st_uid != 0
            or (filesystem not in {'hammer2', *CGD_EXTENT_CHECK_FILESYSTEMS} and block.st_rdev != descriptor['root']['device'])
            or os.minor(block.st_rdev) != os.minor(raw_info.st_rdev)):
        raise ValueError("Native NetBSD CGD device nodes differ from the caller descriptor")
    if is_ffs:
        dumpfs = root_path("/usr/sbin/dumpfs")
        version = "ufs1" if filesystem == "ufs1" else "ufs2"
        identity = {"ffs": ffs_superblock_identity(observe([str(dumpfs), "-s", raw]), raw, filesystem=version),
                    "wapbl": True}
    elif refuse or filesystem in {'hammer2', 'zfs'}:
        target = descriptor['mountpoint']
        held = open_mount_directory(target)
        try:
            if mount_root_metadata(os.fstat(held)) != descriptor['root']:
                raise ValueError('NetBSD CGD mount root differs from the login descriptor')
            identity = {filesystem: cgd_partition_identity(raw, raw_info, claim['source']['bytes'], filesystem,
                                                          mountpoint=target, output=observe, pool=pool)}
            if mount_root_metadata(Path(target).lstat()) != descriptor['root']:
                raise ValueError('NetBSD CGD mount root changed during observation')
        finally:
            os.close(held)
    else:
        fstyp = root_path("/usr/sbin/fstyp")
        fstyp_name, label_type = ('msdosfs', 'MSDOS') if filesystem == 'fat32' else ('ntfs', 'NTFS')
        if observe([str(fstyp), '-u', raw]) != fstyp_name + '\n':
            raise ValueError(f'Native CGD data partition is not {filesystem.upper()}')
        capacity = claim['source']['bytes']
        extent = cgd_slice_extent(raw, capacity, label_type, observe)
        facts = cgd_partition_identity(raw, raw_info, capacity, filesystem)
        identity = {filesystem: facts | {'slice_bytes': extent}}
    if mount_row() != original_mount or cgd_chain() != original_cgd:
        raise ValueError("NetBSD CGD mount or its vnode backing changed during observation")
    return {"system": "NetBSD", "boot": boot or claim["lock"]["boot"], "image": claim["image"],
            "source": claim["source"], "profile": claim["profile"], "cgd": original_cgd,
            "mount": descriptor, **identity}
