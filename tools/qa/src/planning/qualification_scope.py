"""Expand the fixed storage cases in the native test profiles."""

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
        (("luks", "luks1", "veracrypt"), ("file",), ("btrfs", "ext4", "xfs", "ntfs", "exfat", "fat32"), "login-user", "default"),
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
DEFAULT_FILE_ROUTES = {
    "linux": (("luks", "btrfs"), ("luks1", "btrfs"), ("veracrypt", "btrfs")),
    "freebsd": (("geli", "ufs2"), ("veracrypt", "ufs2")),
    "netbsd": (("cgd", "ufs2"),),
    "openbsd": (("softraid", "ufs2"), ("raid1c", "ufs2"), ("veracrypt", "ufs2")),
    "dragonflybsd": (("luks1", "ufs1"), ("veracrypt", "hammer2")),
    "macos": (("apple", "apfs"), ("apfs", "apfs"), ("veracrypt", "exfat")),
}
DEFAULT_BACKING = {
    "linux": "btrfs",
    "freebsd": "ufs2",
    "netbsd": "ufs2",
    "openbsd": "ufs2",
    "dragonflybsd": "hammer2",
    "macos": "apfs",
}
SELECTABLE_CIPHERS = {"luks", "luks1", "veracrypt"}
BINARY_KEYFILE_BACKENDS = SELECTABLE_CIPHERS | {"geli", "pefs"}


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


PLATFORMS = {"archlinux": "Arch Linux", "debian": "Debian", "ubuntu": "Ubuntu", "fedora": "Fedora",
             "opensuse": "openSUSE", "gentoo": "Gentoo", "freebsd": "FreeBSD", "netbsd": "NetBSD",
             "openbsd": "OpenBSD", "dragonflybsd": "DragonFly BSD", "macos": "macOS"}


def filesystem_scope(host, *, mac_usb_assigned=False):
    routes = [key.split("/") for key in storage_scope_keys(host, mac_usb_assigned=mac_usb_assigned)]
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


def default_storage_routes(family, *, alternate_privilege=True):
    privilege = "login-user" if family == "macos" else "mixed"
    disk = [(backend, filesystem, "inner", "file", privilege)
            for backend, filesystem in DEFAULT_FILE_ROUTES[family]]
    if family == "linux" and alternate_privilege:
        disk.append(("veracrypt", "btrfs", "inner", "file", "login-user"))
    backing = [(backend, DEFAULT_BACKING[family], "backing", "file-backed-dir", "mixed")
               for engines, sources, _ in DIRECTORY_SCOPE[family] if sources == FILE_BACKING
               for backend in engines]
    return disk + backing


def preferences_scope_keys(host):
    if host not in HOST_IDS:
        raise ValueError("unknown qualification host")
    family = "linux" if host in LINUX else host
    keys = []
    for backend, filesystem, role, source, privilege in default_storage_routes(family):
        if role == "backing":
            route_privilege = "login-user" if family == "macos" else privilege
            keys.append("/".join((host, "R02", backend, filesystem, role, source,
                                  route_privilege, "cli", "passphrase", "none", "default")))
    return tuple(sorted(keys))


def credential_scope_keys(host):
    if host == 'dragonflybsd':
        return ('dragonflybsd/R07/luks1/ufs1/inner/file/mixed/cli/passphrase/aes/default',)
    [cryfs] = [key for key in preferences_scope_keys(host) if key.split('/')[2] == 'cryfs']
    key = cryfs.replace('/R02/', '/R07/')
    if host == 'macos':
        base = key.removesuffix('/default')
        return base + '/happy-only', base + '/credential-refusals'
    return key,


def keyfile_regression_keys(host):
    if host not in HOST_IDS:
        raise ValueError('unknown qualification host')
    family = 'linux' if host in LINUX else host
    variants = ('happy-only', 'changed-keyfile') if host == 'macos' else ('default',)
    return tuple('/'.join((host, 'R08', backend, filesystem, role, source, privilege, 'cli', 'keyfile', 'aes', variant))
                 for backend, filesystem, role, source, privilege in default_storage_routes(family, alternate_privilege=False)
                 if role == 'inner' and backend in BINARY_KEYFILE_BACKENDS for variant in variants)


def linux_worker_loss_key(host, backend):
    if host not in LINUX or backend not in DIRECTORY_ENGINES:
        raise ValueError("R03 requires an installed Linux supervised directory engine")
    return f"{host}/R03/{backend}/none/none/file-backed-dir/login-user/cli/passphrase/none/default"


def bsd_macos_worker_loss_keys(host):
    if host not in {"freebsd", "netbsd", "openbsd", "dragonflybsd", "macos"}:
        raise ValueError("BSD and Mac worker loss requires an assigned native directory engine")
    keys = (key.replace('/R02/', '/R03/') for key in preferences_scope_keys(host) if key.split('/')[2] in DIRECTORY_ENGINES)
    return tuple(keys)


def refusal_scope_keys(host):
    if host not in HOST_IDS:
        raise ValueError("unknown qualification host")
    family = "linux" if host in LINUX else host
    routes = default_storage_routes(family)
    keys = []
    for identifier in ("V04", "V05", "V06", "V07"):
        for route in routes:
            cipher = "aes" if route[2] == "inner" else "none"
            keys.append("/".join((host, identifier, *route, "cli", "passphrase", cipher, "default")))

    # V08 combines a read-only refusal on the default disk fixture and an
    # invalid inner filesystem selection on a separate directory fixture.
    keys.append("/".join((host, "V08", *routes[0], "cli", "passphrase", "aes", "default")))
    return tuple(sorted(keys))


def metadata_scope_keys(host):
    if host not in HOST_IDS:
        raise ValueError("unknown qualification host")
    family = "linux" if host in LINUX else host
    keys = []
    for backend, filesystem, role, source, privilege in default_storage_routes(family):
        if family == 'macos' and role == 'backing':
            privilege = 'login-user'
        ciphers = ("aes" if role == "inner" else "none",)
        if backend in SELECTABLE_CIPHERS:
            ciphers = ("aes", "serpent", "twofish")
        credentials = ("passphrase", "keyfile") if backend in BINARY_KEYFILE_BACKENDS else ("passphrase",)
        for cipher, credential in product(ciphers, credentials):
            keys.append("/".join((host, "V09", backend, filesystem, role, source, privilege,
                                  "cli", credential, cipher, "default")))
    return tuple(sorted(keys))


def reboot_scope_keys(host):
    if host not in HOST_IDS:
        raise ValueError("unknown qualification host")
    if host == "macos":
        return ()
    family = "linux" if host in LINUX else host
    keys = []
    for route in default_storage_routes(family, alternate_privilege=False):
        cipher = "aes" if route[2] == "inner" else "none"
        keys.append("/".join((host, "V10", *route, "cli", "passphrase", cipher, "default")))
    return tuple(sorted(keys))
