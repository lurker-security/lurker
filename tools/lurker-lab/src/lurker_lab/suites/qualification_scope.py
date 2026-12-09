"""Expand the fixed V01–V03 storage tables in the native test profiles."""

from itertools import product

from lurker_lab.common.inventory import HOST_IDS
from .catalog import LINUX


FILESYSTEMS = ("ext4", "btrfs", "xfs", "apfs", "ufs1", "ufs2", "hammer2", "ntfs", "exfat", "zfs")
DIRECTORY_ENGINES = ("gocryptfs", "cryfs", "cryptomator")
DISK_SOURCES = ("file", "device")
FILE_BACKING = ("file-backed-dir",)

# Each entry gives the backend, source kinds, filesystems, privilege and key
# variant. The profile declares the cases independently of host capabilities.
DISK_SCOPE = {
    "linux": (
        (("luks", "luks1", "veracrypt"), DISK_SOURCES, FILESYSTEMS, "mixed", "default"),
        (("veracrypt",), ("file",), ("btrfs", "ext4", "xfs", "ntfs", "exfat", "fat32"), "login-user", "default"),
    ),
    "freebsd": (
        (("geli", "veracrypt"), DISK_SOURCES, ("ext4", "btrfs", "xfs", "ufs1", "ufs2", "hammer2", "ntfs", "exfat", "zfs"), "mixed", "default"),
    ),
    "netbsd": (
        (("cgd",), DISK_SOURCES, ("ext4", "ufs1", "ufs2", "hammer2", "ntfs", "exfat", "zfs", "fat32"), "mixed", "default"),
    ),
    "openbsd": (
        (("softraid", "raid1c", "veracrypt"), DISK_SOURCES, ("ufs1", "ufs2", "ntfs", "exfat"), "mixed", "default"),
    ),
    "dragonflybsd": (
        (("luks1", "veracrypt"), DISK_SOURCES, ("ext4", "ufs1", "hammer2", "ntfs", "exfat"), "mixed", "default"),
        (("veracrypt",), ("file",), ("fat32",), "mixed", "exchange"),
    ),
    "macos": (
        (("apple",), ("file",), ("apfs", "exfat", "ext4", "ntfs", "zfs", "fat32"), "login-user", "default"),
        (("apfs",), ("file",), ("apfs",), "login-user", "default"),
        (("apfs",), ("device",), ("apfs",), "mixed", "default"),
        (("veracrypt",), ("file",), ("apfs", "exfat", "ext4", "ntfs", "ufs2", "zfs", "btrfs", "xfs", "fat32"), "login-user", "default"),
        (("veracrypt",), ("device",), ("exfat",), "mixed", "default"),
    ),
}
DIRECTORY_SCOPE = {
    "linux": ((DIRECTORY_ENGINES, FILE_BACKING, FILESYSTEMS),),
    "freebsd": (
        (DIRECTORY_ENGINES, FILE_BACKING, ("ext4", "ufs1", "ufs2", "hammer2", "ntfs", "exfat", "zfs")),
        (("pefs",), FILE_BACKING, ("ext4", "ufs1", "ufs2", "hammer2", "zfs")),
    ),
    "netbsd": ((("cryfs",), FILE_BACKING, ("ext4", "ufs1", "ufs2", "hammer2", "ntfs", "zfs")),),
    "openbsd": ((("cryfs",), FILE_BACKING, ("ufs1", "ufs2", "ntfs")),),
    "dragonflybsd": (
        (DIRECTORY_ENGINES, FILE_BACKING, ("ext4", "ufs1", "hammer2", "ntfs", "exfat")),
        (DIRECTORY_ENGINES, ("device-backed-dir",), ("hammer2",)),
    ),
    "macos": ((DIRECTORY_ENGINES, FILE_BACKING, ("apfs", "exfat", "ext4", "ntfs", "ufs2", "zfs")),),
}
READER_SCOPE = {"freebsd": ("apfs",), "openbsd": ("ext4", "xfs", "apfs")}


def storage_scope_keys(host, *, mac_usb_assigned=False):
    if host not in HOST_IDS:
        raise ValueError("unknown qualification host")
    if mac_usb_assigned and host != "macos":
        raise ValueError("the Mac USB extension requires the macOS profile")
    family = "linux" if host in LINUX else host
    keys = []
    for backends, sources, filesystems, privilege, variant in DISK_SCOPE[family]:
        for backend, source, filesystem in product(backends, sources, filesystems):
            keys.append("/".join((host, "V01", backend, filesystem, "inner", source, privilege,
                                  "cli", "passphrase", "aes", variant)))
    for backends, sources, filesystems in DIRECTORY_SCOPE[family]:
        for backend, source, filesystem in product(backends, sources, filesystems):
            keys.append("/".join((host, "V02", backend, filesystem, "backing", source,
                                  "mixed", "cli", "passphrase", "none", "default")))
    for filesystem in READER_SCOPE.get(family, ()):
        keys.append("/".join((host, "V03", "veracrypt", filesystem, "inner", "file",
                              "mixed", "cli", "passphrase", "none", "reader")))
    if mac_usb_assigned:
        for backend, filesystem in (("apfs", "apfs"), ("veracrypt", "exfat")):
            keys.append("/".join((host, "V01", backend, filesystem, "inner", "physical-sample",
                                  "mixed", "cli", "passphrase", "aes", "usb")))
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate native storage scope key")
    return tuple(sorted(keys))


def filesystem_scope(host):
    routes = [key.split("/") for key in storage_scope_keys(host)]
    cells = []
    for filesystem in FILESYSTEMS:
        selected = [parts for parts in routes if parts[3] == filesystem and parts[4] == "inner"]
        if not selected:
            cells.append("outside the profile")
            continue
        modes = {parts[1] for parts in selected}
        availability = "writable" if "V01" in modes else "reader-only"
        details = ", ".join(sorted({f"{parts[2]} {parts[5]} ({parts[6]})" for parts in selected}))
        cells.append(f"{availability} | {details}")
    return cells
