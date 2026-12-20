"""Product names and full native backend sets for release qualification."""

PRODUCTS = ["lurker", "lurker-desktop", "lurker-helper"]
LINUX = {"archlinux", "debian", "ubuntu", "fedora", "opensuse", "gentoo"}
BACKENDS = {
    "linux": ["luks", "luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "freebsd": ["geli", "pefs", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "netbsd": ["cgd", "cryfs"], "openbsd": ["softraid", "raid1c", "veracrypt", "cryfs"],
    "dragonflybsd": ["luks1", "veracrypt"],
    "macos": ["apple", "apfs", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
}

# Match the absolute formatter and mount paths used by the native vault adapters.
BSD_FILESYSTEM_TOOLS = {
    "FreeBSD": ("/usr/local/sbin/mkfs.ext4", "/usr/local/sbin/mkfs.xfs", "/usr/local/sbin/ntfs2btrfs",
                "/usr/local/sbin/mkntfs", "/usr/local/bin/ntfs-3g", "/usr/local/sbin/mkexfatfs", "/usr/local/sbin/mount.exfat"),
    "OpenBSD": ("/usr/local/sbin/mkntfs", "/usr/local/bin/ntfs-3g",
                "/usr/local/sbin/mkexfatfs", "/usr/local/sbin/mount.exfat-fuse"),
    "NetBSD": ("/sbin/newfs_msdos", "/sbin/mount_msdos", "/sbin/zfs", "/sbin/zpool", "/usr/sbin/zdb", "/sbin/mount_zfs"),
}
TCPLAY_LIBRARY = "/usr/lib/libtcplay.so"
