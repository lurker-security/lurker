"""Combine executable candidates from all native development selections."""

from lurker_lab.common.inventory import HOST_IDS
from .bsd_veracrypt_profile import HOSTS as BSD_VERACRYPT_PROFILE_HOSTS
from .catalog import LINUX
from .desktop_recipe import macos_desktop_recipe
from .development_catalog import (BSD_STORAGE_HOSTS, DEVELOPMENT_SUITES, DIRECTORY_METADATA_HOSTS, DISTRIBUTION_CASES,
                                  development_catalog)
from .schema import plan_row
from .storage_options_recipe import HOSTS as STORAGE_OPTION_HOSTS


# Unrestricted selections use the full host list. These selections have
# platform-specific native dependencies or executables.
SELECTION_HOSTS = {
    "linux-btrfs": LINUX,
    "linux-reboot": LINUX,
    "linux-userspace-veracrypt": LINUX,
    "linux-preferences": LINUX,
    "linux-directory": LINUX,
    "linux-luks1": LINUX,
    "linux-ext4": LINUX,
    "linux-xfs": LINUX,
    "linux-ntfs": LINUX,
    "linux-exfat": LINUX,
    "linux-hammer2": LINUX,
    "linux-zfs": LINUX,
    "linux-apfs": LINUX,
    "linux-create-refusal": LINUX,
    "policy": LINUX,
    "regression": set(HOST_IDS) - {"macos"},
    "freebsd-profile": {"freebsd"},
    "freebsd-reboot": {"freebsd"},
    "freebsd-device-storage": {"freebsd"},
    "linux-keyslots": LINUX,
    "linux-cross-mode": LINUX,
    "linux-force": LINUX,
    "linux-ufs2-namespace": LINUX,
    "linux-tagged-mount": LINUX,
    "linux-wayland": LINUX,
    "distribution": DISTRIBUTION_CASES.keys(),
    "openbsd": {"openbsd"},
    "openbsd-device-storage": {"openbsd"},
    "openbsd-reboot": {"openbsd"},
    "openbsd-softraid-metadata": {"openbsd"},
    "netbsd": {"netbsd"},
    "netbsd-wedge": {"netbsd"},
    "netbsd-reboot": {"netbsd"},
    "dragonfly-abi": {"dragonflybsd"},
    "dragonfly-platform": {"dragonflybsd"},
    "dragonfly-device": {"dragonflybsd"},
    "dragonfly-reboot": {"dragonflybsd"},
    "dragonfly-luks1-metadata": {"dragonflybsd"},
    "dragonfly-disk-metadata": {"dragonflybsd"},
    "macos-images": {"macos"},
    "macos-storage": {"macos"},
    "macos-reopen": {"macos"},
    "macos-platform": {"macos"},
    "macos-startup": {"macos"},
    "macos-directory": {"macos"},
    "macos-preferences": {"macos"},
    "linux-luks-metadata": LINUX,
    "linux-veracrypt-metadata": LINUX,
    "bsd-veracrypt-metadata": BSD_VERACRYPT_PROFILE_HOSTS,
    "directory-metadata": DIRECTORY_METADATA_HOSTS,
    "storage-options": STORAGE_OPTION_HOSTS,
    "bsd-file-refusals": BSD_STORAGE_HOSTS,
    "bsd-file-storage": BSD_STORAGE_HOSTS,
    "bsd-directory-storage": BSD_STORAGE_HOSTS,
}


def qualification_candidates(lockfile_sha256, registered):
    """Return one frozen recipe per case key, with its original dependencies."""
    recipes, rows = {}, {}
    for selection in DEVELOPMENT_SUITES:
        hosts = sorted(SELECTION_HOSTS.get(selection, HOST_IDS))
        catalog, selected = development_catalog(hosts, lockfile_sha256, registered, suite=selection)
        for row in selected:
            plan_row(row)
            key, stamp = row["key"], row["recipe_sha256"]
            recipe = catalog["recipes"][stamp]
            if key in rows and (rows[key] != row or recipes[stamp] != recipe):
                raise ValueError("qualification selections disagree on the recipe for " + key)
            rows[key] = row
            recipes[stamp] = recipe
    if macos_desktop_recipe('macos', startup_text=True)['key'] in rows:
        fallback = rows.pop(macos_desktop_recipe('macos')['key'], None)
        if fallback is not None:
            del recipes[fallback['recipe_sha256']]
    return {"schema": 1, "kind": "qualification", "recipes": recipes}, [rows[key] for key in sorted(rows)]
