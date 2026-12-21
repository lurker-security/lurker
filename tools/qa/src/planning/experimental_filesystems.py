"""Keep experimental filesystem procedures outside the stable product matrix."""

from .catalog import LINUX


ENABLED = False
SUITES = frozenset({"linux-hammer2", "linux-ufs2-namespace", "linux-apfs", "distribution", "policy"})

# Check the method as well as the OS. A name alone does not identify support.
LINUX_FORMATS = ("btrfs", "ext4", "xfs", "ntfs", "exfat", "fat32", "zfs")
FREEBSD_FORMATS = ("ufs2", "ufs1", "ext4", "btrfs", "xfs", "ntfs", "exfat", "zfs")
OPENBSD_FORMATS = ("ufs2", "ufs1", "ntfs", "exfat")
APPLE_FORMATS = ("apfs", "exfat", "fat32", "ntfs", "zfs")
WRITABLE = {
    "linux": dict.fromkeys(("luks", "luks1", "veracrypt"), LINUX_FORMATS),
    "freebsd": dict.fromkeys(("geli", "veracrypt"), FREEBSD_FORMATS),
    "openbsd": dict.fromkeys(("softraid", "raid1c", "veracrypt"), OPENBSD_FORMATS),
    "netbsd": {"cgd": ("ufs2", "ufs1", "fat32", "ntfs", "exfat", "hammer2", "zfs")},
    "dragonflybsd": {"luks1": ("ufs1", "hammer2"), "veracrypt": ("hammer2", "ufs1", "fat32")},
    "macos": {"apfs": ("apfs",), "apple": APPLE_FORMATS, "veracrypt": (*APPLE_FORMATS, "btrfs", "xfs")},
}
READ_ONLY = {("openbsd", "veracrypt", "ext4")}


def methods(host):
    return WRITABLE["linux" if host in LINUX else host]


def contains(recipe):
    host, identifier, backend, filesystem, role, *_ = recipe["key"].split("/")
    if filesystem == "none":
        return False
    if identifier in {"V03", "O05"}:
        return (host, backend, filesystem) not in READ_ONLY
    supported = methods(host)
    if role == "backing":
        return not any(filesystem in formats for formats in supported.values())
    return filesystem not in supported.get(backend, ())


def report_matrix(host):
    matrix = {method: list(formats) for method, formats in methods(host).items()}
    for platform, method, filesystem in sorted(READ_ONLY):
        if platform == host:
            matrix[method].append(filesystem + " (read only)")
    return matrix
