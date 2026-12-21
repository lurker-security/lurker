"""Fixed development selections shared by the planner and native worker."""

import hashlib

from lurker_lab.common.records import json_bytes
from lurker_lab.common.assertions import validate_expected
from .catalog import LINUX, bounded_close_recipe, pilot_catalog
from lurker_lab.suites.bsd.bsd_file_lifecycle import BSD_FILE_HOSTS as BSD_STORAGE_HOSTS, bsd_file_lifecycle_recipe
from lurker_lab.suites.bsd.bsd_passphrase_refusal import ROUTES as BSD_PASSPHRASE_ROUTES, bsd_passphrase_refusal_recipe
from lurker_lab.suites.linux.linux_folder_recovery import linux_folder_recovery_recipe
from lurker_lab.suites.linux.linux_force_recipe import CREDENTIALS as FORCE_CREDENTIALS, linux_force_recipe
from lurker_lab.suites.linux.linux_preferences import linux_preferences_recipe
from lurker_lab.suites.directories.directory_profile import DIRECTORY_PROFILE_READERS
from lurker_lab.suites.linux.linux_directory_profile import linux_directory_profile_recipe
from lurker_lab.suites.linux.linux_directory_lifecycle import linux_directory_lifecycle_recipe
from lurker_lab.suites.linux.linux_directory_reboot import linux_directory_reboot_recipe
from lurker_lab.suites.linux.linux_directory_busy import linux_directory_busy_recipe
from lurker_lab.suites.linux.linux_directory_duplicate import linux_directory_duplicate_recipe
from lurker_lab.suites.linux.linux_directory_refusal import linux_directory_refusal_recipe
from lurker_lab.suites.linux.linux_directory_wrong_credential import linux_directory_wrong_credential_recipe
from lurker_lab.suites.linux.linux_plain_btrfs import DIRECTORY_FILESYSTEMS as DIRECTORY_BACKINGS
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_MD_FILESYSTEM_MOUNTS
from lurker_lab.suites.freebsd.freebsd_plain_ufs2 import FREEBSD_FUSE_BACKINGS
from lurker_lab.suites.freebsd.freebsd_reboot_case import freebsd_reboot_recipe
from lurker_lab.suites.freebsd.freebsd_directory_reboot import freebsd_directory_reboot_recipe
from lurker_lab.suites.dragonfly.dragonfly_reboot_recipe import dragonfly_reboot_recipe
from lurker_lab.suites.dragonfly.dragonfly_directory_reboot import dragonfly_directory_reboot_recipe
from lurker_lab.suites.dragonfly.dragonfly_combined_reboot import dragonfly_combined_reboot_recipe
from lurker_lab.suites.linux.linux_reboot_recipe import BACKENDS as LINUX_REBOOT_BACKENDS, linux_reboot_recipe
from lurker_lab.suites.netbsd.netbsd_directory_reboot import netbsd_directory_reboot_recipe
from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
from lurker_lab.suites.openbsd.openbsd_directory_reboot import openbsd_directory_reboot_recipe
from lurker_lab.suites.openbsd.openbsd_reboot_recipe import openbsd_reboot_recipe
from lurker_lab.suites.freebsd.freebsd_preferences import (BACKENDS as FREEBSD_PREFERENCES_BACKENDS, freebsd_directory_lifecycle_recipe, freebsd_directory_profile_recipe,
                                  freebsd_preferences_recipe, freebsd_worker_loss_recipe)
from lurker_lab.suites.dragonfly.dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_BACKINGS
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE
from lurker_lab.suites.dragonfly.dragonfly_credential import dragonfly_credential_recipe
from lurker_lab.suites.dragonfly.dragonfly_folder_lifecycle import FOLDER_VARIANTS, dragonfly_folder_lifecycle_recipe, dragonfly_worker_loss_recipe
from lurker_lab.suites.dragonfly.dragonfly_preferences import (dragonfly_directory_lifecycle_recipe, dragonfly_directory_profile_recipe,
                                    dragonfly_go_backing_recipe, dragonfly_preferences_recipe)
from lurker_lab.suites.directories.directory_busy import directory_busy_recipe
from lurker_lab.suites.directories.directory_credential_recipe import directory_credential_recipe, macos_credential_refusal_recipe
from lurker_lab.suites.directories.directory_duplicate import directory_duplicate_recipe
from lurker_lab.suites.directories.directory_preferences import directory_destination_recipe, directory_wrong_credential_recipe
from lurker_lab.suites.interfaces.credential_recipe import credential_smoke_recipe
from lurker_lab.suites.desktop.desktop_recipe import desktop_smoke_recipe, macos_desktop_recipe
from lurker_lab.suites.desktop.desktop_mismatch_recipe import desktop_mismatch_recipe, macos_desktop_mismatch_recipe
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_handoff_recipe, desktop_storage_recipe
from lurker_lab.common.dragonfly_recipe import dragonfly_abi_recipe
from lurker_lab.suites.dragonfly.dragonfly_fat32_case import dragonfly_fat32_recipe
from lurker_lab.suites.dragonfly.dragonfly_luks1_partition_case import dragonfly_luks1_partition_recipe
from lurker_lab.suites.dragonfly.dragonfly_go_replacement import dragonfly_go_replacement_recipe
from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import bsd_veracrypt_lifecycle_recipe, dragonfly_veracrypt_lifecycle_recipe
from lurker_lab.suites.bsd.bsd_veracrypt_reboot import bsd_veracrypt_reboot_recipe
from lurker_lab.suites.dragonfly.dragonfly_luks1_recipe import CREDENTIALS as DRAGONFLY_LUKS1_CREDENTIALS, dragonfly_luks1_profile_recipe
from lurker_lab.suites.dragonfly.dragonfly_storage_fixture import DRAGONFLY_LUKS1_CIPHERS
from lurker_lab.suites.file_crypto.file_catalog import (age_recipient_recipe, cms_mixed_recipe, cms_recipient_recipe,
                           cms_shared_recipe, gpg_mixed_recipe, gpg_passphrase_recipe,
                           gpg_recipient_recipe)
from lurker_lab.suites.file_crypto.file_dependencies_recipe import file_dependencies_recipe
from lurker_lab.suites.file_crypto.file_output_recipe import file_output_recipe
from lurker_lab.suites.file_crypto.file_truncated_recipe import file_truncated_recipe
from lurker_lab.suites.interfaces.helper_recipe import helper_smoke_recipe
from lurker_lab.suites.linux.linux_block_file_recipe import linux_block_file_recipe
from lurker_lab.suites.linux.linux_btrfs_recipe import linux_btrfs_recipe
from lurker_lab.suites.linux.linux_luks_device import luks_device_recipe
from lurker_lab.suites.storage.storage_busy_recipe import bsd_busy_recipe, linux_busy_recipe
from lurker_lab.suites.storage.storage_duplicate_recipe import linux_duplicate_recipe
from lurker_lab.suites.linux.linux_luks_refusal_recipe import linux_luks_refusal_recipe
from lurker_lab.suites.linux.linux_metadata_recipe import METADATA_PROFILES, VERACRYPT_METADATA_PROFILES, linux_metadata_recipe
from lurker_lab.suites.storage.storage_keyfile_regression import (dragonfly_keyfile_regression_recipe, freebsd_keyfile_regression_recipe,
                                         linux_keyfile_regression_recipe)
from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import ROUTES as BSD_VERACRYPT_ROUTES, bsd_veracrypt_keyfile_recipe
from lurker_lab.suites.bsd.bsd_veracrypt_profile import HOSTS as BSD_VERACRYPT_PROFILE_HOSTS, bsd_veracrypt_profile_recipe
from lurker_lab.suites.bsd.bsd_veracrypt_refusal import bsd_veracrypt_refusal_recipe
from lurker_lab.suites.bsd.bsd_destination_refusal import ROUTES as BSD_DESTINATION_ROUTES, bsd_destination_recipe
from lurker_lab.suites.macos.macos_image_recipe import BACKENDS as MACOS_IMAGE_BACKENDS, macos_image_metadata_recipe, macos_image_recipe
from lurker_lab.suites.macos.macos_image_storage import macos_image_storage_recipe
from lurker_lab.suites.macos.macos_ext4_storage import BACKENDS as MACOS_EXT4_BACKENDS, macos_ext4_storage_recipe
from lurker_lab.suites.macos.macos_directory_storage import FILESYSTEMS as MACOS_DIRECTORY_FILESYSTEMS, macos_directory_storage_recipe
from lurker_lab.suites.macos.macos_veracrypt_storage import FILESYSTEMS as MACOS_VERACRYPT_FILESYSTEMS, macos_veracrypt_storage_recipe
from lurker_lab.suites.macos.macos_partition_storage import FILESYSTEMS as MACOS_PARTITION_BACKENDS, macos_partition_storage_recipe
from lurker_lab.suites.macos.macos_veracrypt_profile import macos_veracrypt_profile_recipe
from lurker_lab.suites.storage.veracrypt_listing import VERACRYPT_CIPHERS, VERACRYPT_CREDENTIALS
from lurker_lab.suites.macos.macos_keyfile_case import macos_keyfile_recipe
from lurker_lab.suites.macos.macos_fuse_reopen import BACKENDS as MACOS_FUSE_REOPEN_BACKENDS, macos_fuse_reopen_recipe
from lurker_lab.suites.macos.macos_guardian_case import ROUTES as MACOS_GUARDIAN_ROUTES, macos_guardian_recipe
from lurker_lab.suites.macos.macos_device_refusal import macos_device_policy_recipe
from lurker_lab.suites.macos.macos_directory_case import ROUTES as MACOS_DIRECTORY_ROUTES, macos_directory_recipe
from lurker_lab.suites.macos.macos_preferences import macos_directory_profile_recipe, macos_preferences_recipe
from lurker_lab.suites.macos.macos_worker_loss import macos_worker_loss_recipe
from lurker_lab.suites.macos.macos_reopen import macos_reopen_recipe
from lurker_lab.suites.macos.macos_ufs_rename import macos_ufs_rename_recipe
from lurker_lab.suites.freebsd.freebsd_geli_recipe import FILESYSTEMS as FREEBSD_GELI_FILESYSTEMS, freebsd_geli_metadata_recipe, freebsd_geli_recipe
from lurker_lab.suites.freebsd.freebsd_backing_case import freebsd_pefs_metadata_recipe
from lurker_lab.suites.freebsd.freebsd_cryptomator_case import freebsd_cryptomator_recipe
from lurker_lab.suites.freebsd.freebsd_guardian_file import BACKENDS as FREEBSD_GUARDIAN_BACKENDS, FILE_SYSTEMS as FREEBSD_GUARDIAN_FILESYSTEMS
from lurker_lab.suites.freebsd.freebsd_guardian_file import freebsd_guardian_file_recipe
from lurker_lab.suites.freebsd.freebsd_guardian_file_admin import NATIVE_PARTITIONS as FREEBSD_NATIVE_PARTITIONS
from lurker_lab.suites.freebsd.freebsd_guardian_storage import freebsd_guardian_storage_recipe
from lurker_lab.suites.packages.gentoo_device_recipe import gentoo_device_recipe
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_recipe import netbsd_cgd_metadata_recipe
from lurker_lab.suites.netbsd.netbsd_partition_case import netbsd_partition_recipe
from lurker_lab.suites.netbsd.netbsd_recovery_recipe import netbsd_recovery_recipe
from lurker_lab.suites.netbsd.netbsd_mapping_recipe import netbsd_mapping_recipe
from lurker_lab.suites.netbsd.netbsd_preferences import (netbsd_cryfs_profile_recipe, netbsd_directory_lifecycle_recipe, netbsd_preferences_recipe,
                                 netbsd_worker_loss_recipe)
from lurker_lab.suites.netbsd.netbsd_plain_ffs import NETBSD_PLAIN_BACKINGS
from lurker_lab.suites.netbsd.netbsd_ntfs_recipe import netbsd_cryfs_namespace_recipe, netbsd_ntfs_recipe
from lurker_lab.suites.openbsd.openbsd_cryfs_recipe import openbsd_cryfs_recipe
from lurker_lab.suites.openbsd.openbsd_crypto_disk import OPENBSD_CRYPTO_DISK_FILESYSTEMS
from lurker_lab.suites.openbsd.openbsd_crypto_disk_case import openbsd_crypto_disk_recipe
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS
from lurker_lab.suites.openbsd.openbsd_preferences import (openbsd_cryfs_profile_recipe, openbsd_directory_lifecycle_recipe,
                                  openbsd_preferences_recipe, openbsd_worker_loss_recipe)
from lurker_lab.suites.openbsd.openbsd_plain_ffs import OPENBSD_PLAIN_BACKINGS
from lurker_lab.suites.openbsd.openbsd_raid1c_recipe import (SURVIVOR_SLOTS, openbsd_raid1c_busy_recipe, openbsd_raid1c_duplicate_recipe,
                                     openbsd_raid1c_input_refusal_recipe, openbsd_raid1c_lifecycle_recipe, openbsd_raid1c_metadata_recipe,
                                     openbsd_raid1c_passphrase_recipe, openbsd_raid1c_reboot_recipe, openbsd_raid1c_storage_recipe,
                                     openbsd_raid1c_survivor_recipe)
from lurker_lab.suites.openbsd.openbsd_softraid_recipe import openbsd_softraid_metadata_recipe
from lurker_lab.suites.bsd.bsd_reader_recipe import READER_TOOLS, freebsd_reader_recipe, openbsd_reader_recipe
from .qualification_scope import DIRECTORY_ENGINES, refusal_scope_keys
from lurker_lab.suites.schema import case_key, fields, slug
from lurker_lab.suites.storage.sqlite_recipe import sqlite_profile_recipe
from lurker_lab.suites.storage.storage_recipe import UFS1_FILE_PACKAGES, dragonfly_luks1_lifecycle_recipe, storage_case_recipe, storage_smoke_recipe
from lurker_lab.suites.storage.storage_options_recipe import HOSTS as STORAGE_OPTION_HOSTS, macos_storage_refusal_recipe, storage_options_recipe
from lurker_lab.suites.linux.linux_create_policy_recipe import FILESYSTEMS as POLICY_FILESYSTEMS, linux_create_policy_recipe
from lurker_lab.suites.linux.linux_device_policy_recipe import linux_device_policy_recipe
from lurker_lab.suites.linux.linux_destination_recipe import LINUX_DESTINATION_ROUTES, linux_destination_recipe
from lurker_lab.suites.linux.linux_keyslot_payload import keyslot_payload_recipe
from lurker_lab.suites.linux.linux_keyslots_recipe import linux_keyslots_recipe
from lurker_lab.suites.linux.linux_cross_mode import cross_mode_recipe
from lurker_lab.suites.linux.linux_userspace_file import FILESYSTEM_READERS as USERSPACE_FILESYSTEMS, linux_userspace_file_recipe
from lurker_lab.suites.linux.linux_userspace_veracrypt import linux_userspace_veracrypt_recipe
from lurker_lab.suites.linux.linux_tagged_mount import tagged_mount_recipe
from lurker_lab.suites.desktop.wayland_recipe import wayland_recipe


DEVELOPMENT_SUITES = ("smoke", "file", "frontend", "storage", "linux-btrfs", "linux-luks1", "linux-ext4", "linux-xfs", "linux-ntfs", "linux-exfat", "linux-hammer2", "linux-zfs", "linux-apfs", "linux-create-refusal",
                      "policy", "regression", "implemented", "linux-reboot",
                      "freebsd-profile", "freebsd-device-storage", "freebsd-reboot", "linux-keyslots", "linux-cross-mode", "linux-force",
                      "linux-ufs2-namespace", "linux-tagged-mount", "linux-wayland",
                      "distribution", "openbsd", "openbsd-device-storage", "openbsd-reboot", "netbsd", "netbsd-wedge",
                      "netbsd-reboot", "dragonfly-abi", "dragonfly-platform", "dragonfly-device", "dragonfly-reboot",
                      "macos-images", "macos-reopen", "macos-platform", "macos-storage", "macos-startup",
                      "macos-directory", "macos-preferences", "linux-preferences", "linux-directory", "linux-luks-metadata",
                      "linux-veracrypt-metadata", "linux-userspace-veracrypt", "linux-userspace-luks", "directory-metadata", "storage-options", "bsd-file-refusals",
                      "bsd-file-storage", "bsd-directory-storage", "bsd-veracrypt-metadata", "dragonfly-luks1-metadata",
                      "dragonfly-disk-metadata", "openbsd-softraid-metadata")
CATALOG_SUITES = {"pilot": "smoke", "file-pilot": "file", "frontend-pilot": "frontend",
                  "storage-pilot": "storage", "btrfs-pilot": "linux-btrfs", "linux-reboot-pilot": "linux-reboot",
                  "luks1-pilot": "linux-luks1",
                  "ext4-pilot": "linux-ext4", "xfs-pilot": "linux-xfs", "ntfs-pilot": "linux-ntfs", "exfat-pilot": "linux-exfat",
                  "linux-hammer2-pilot": "linux-hammer2", "linux-zfs-pilot": "linux-zfs", "linux-apfs-pilot": "linux-apfs",
                  "create-refusal-pilot": "linux-create-refusal",
                  "policy-pilot": "policy", "regression-pilot": "regression",
                  "implemented-pilot": "implemented", "freebsd-profile-pilot": "freebsd-profile", "freebsd-reboot-pilot": "freebsd-reboot",
                  "freebsd-device-storage-pilot": "freebsd-device-storage",
                  "openbsd-device-storage-pilot": "openbsd-device-storage",
                  "openbsd-reboot-pilot": "openbsd-reboot",
                  "keyslots-pilot": "linux-keyslots", "distribution-pilot": "distribution", "openbsd-pilot": "openbsd",
                  "cross-mode-pilot": "linux-cross-mode", "force-pilot": "linux-force", "ufs2-namespace-pilot": "linux-ufs2-namespace",
                  "tagged-mount-pilot": "linux-tagged-mount", "wayland-pilot": "linux-wayland", "netbsd-pilot": "netbsd",
                  "netbsd-wedge-pilot": "netbsd-wedge",
                  "netbsd-reboot-pilot": "netbsd-reboot",
                  "dragonfly-abi-pilot": "dragonfly-abi", "macos-images-pilot": "macos-images",
                  "dragonfly-platform-pilot": "dragonfly-platform", "dragonfly-device-pilot": "dragonfly-device",
                  "dragonfly-reboot-pilot": "dragonfly-reboot",
                  "macos-reopen-pilot": "macos-reopen", "macos-platform-pilot": "macos-platform", "macos-storage-pilot": "macos-storage",
                  "macos-startup-pilot": "macos-startup",
                  "macos-directory-pilot": "macos-directory", "macos-preferences-pilot": "macos-preferences",
                  "linux-preferences-pilot": "linux-preferences",
                  "linux-directory-pilot": "linux-directory",
                  "luks-metadata-pilot": "linux-luks-metadata",
                  "veracrypt-metadata-pilot": "linux-veracrypt-metadata",
                  "directory-metadata-pilot": "directory-metadata", "userspace-veracrypt-pilot": "linux-userspace-veracrypt",
                  "userspace-luks-pilot": "linux-userspace-luks",
                  "storage-options-pilot": "storage-options", "bsd-file-refusals-pilot": "bsd-file-refusals",
                  "bsd-veracrypt-metadata-pilot": "bsd-veracrypt-metadata",
                  "dragonfly-luks1-metadata-pilot": "dragonfly-luks1-metadata",
                  "dragonfly-disk-metadata-pilot": "dragonfly-disk-metadata",
                  "openbsd-softraid-metadata-pilot": "openbsd-softraid-metadata",
                  "bsd-file-storage-pilot": "bsd-file-storage", "bsd-directory-storage-pilot": "bsd-directory-storage"}
DISTRIBUTION_CASES = {"archlinux": "D01", "debian": "D02", "ubuntu": "D03", "fedora": "D04",
                      "opensuse": "D05", "gentoo": "D06"}
STORAGE_HOSTS = LINUX | BSD_STORAGE_HOSTS
DIRECTORY_METADATA_HOSTS = LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd', 'macos'}


def development_catalog(hosts, lockfile_sha256, registered, *, suite="smoke"):
    if suite not in DEVELOPMENT_SUITES:
        raise ValueError("unknown development suite")
    if suite == 'storage-options' and not set(hosts) <= STORAGE_OPTION_HOSTS:
        raise ValueError('V08 selection requires a supported native file fixture')
    if suite in {'bsd-file-refusals', 'bsd-file-storage'} and not set(hosts) <= BSD_STORAGE_HOSTS:
        raise ValueError('BSD file selection requires native BSD hosts')
    if suite == 'bsd-directory-storage' and not set(hosts) <= BSD_STORAGE_HOSTS:
        raise ValueError('BSD directory selection requires native BSD hosts')
    if suite in {"linux-btrfs", "linux-reboot"} and not set(hosts) <= LINUX:
        raise ValueError("Btrfs development selection requires Linux hosts")
    if suite == "linux-preferences" and not set(hosts) <= LINUX:
        raise ValueError("Linux preferences selection requires Linux hosts")
    if suite == "linux-directory" and not set(hosts) <= LINUX:
        raise ValueError("Linux directory selection requires Linux hosts")
    if suite == "linux-luks1" and not set(hosts) <= LINUX:
        raise ValueError("LUKS1/Btrfs development selection requires Linux hosts")
    if suite == "linux-ext4" and not set(hosts) <= LINUX:
        raise ValueError("ext4 development selection requires Linux hosts")
    if suite == "linux-xfs" and not set(hosts) <= LINUX:
        raise ValueError("XFS development selection requires Linux hosts")
    if suite == "linux-ntfs" and not set(hosts) <= LINUX:
        raise ValueError("NTFS development selection requires Linux hosts")
    if suite == "linux-exfat" and not set(hosts) <= LINUX:
        raise ValueError("exFAT development selection requires Linux hosts")
    if suite == "linux-create-refusal" and not set(hosts) <= LINUX:
        raise ValueError("Destination refusal development selection requires Linux hosts")
    if suite == 'policy' and not set(hosts) <= LINUX:
        raise ValueError('policy development selection currently requires Linux hosts')
    if suite in {'freebsd-profile', 'freebsd-device-storage', 'freebsd-reboot'} and set(hosts) != {'freebsd'}:
        raise ValueError('FreeBSD platform development requires the FreeBSD host')
    if suite == "linux-keyslots" and not set(hosts) <= LINUX:
        raise ValueError("keyslot development selection requires Linux hosts")
    if suite == 'linux-luks-metadata' and not set(hosts) <= LINUX:
        raise ValueError('LUKS metadata development selection requires Linux hosts')
    if suite == 'linux-veracrypt-metadata' and not set(hosts) <= LINUX:
        raise ValueError('VeraCrypt metadata development selection requires Linux hosts')
    if suite == 'bsd-veracrypt-metadata' and not set(hosts) <= BSD_VERACRYPT_PROFILE_HOSTS:
        raise ValueError('Native VeraCrypt metadata requires FreeBSD, OpenBSD or DragonFly BSD hosts')
    if suite in {'dragonfly-luks1-metadata', 'dragonfly-disk-metadata'} and set(hosts) != {'dragonflybsd'}:
        raise ValueError('DragonFly disk metadata requires the DragonFly BSD host')
    if suite == 'openbsd-softraid-metadata' and set(hosts) != {'openbsd'}:
        raise ValueError('Softraid metadata requires the OpenBSD host')
    if suite in {'linux-userspace-veracrypt', 'linux-userspace-luks'} and not set(hosts) <= LINUX:
        raise ValueError('Login-user vault selection requires Linux hosts')
    if suite == 'directory-metadata' and not set(hosts) <= DIRECTORY_METADATA_HOSTS:
        raise ValueError('Directory metadata selection requires a supported host')
    if suite == "linux-cross-mode" and not set(hosts) <= LINUX:
        raise ValueError("cross-mode development selection requires Linux hosts")
    if suite == "linux-force" and not set(hosts) <= LINUX:
        raise ValueError("Force-create development selection requires Linux hosts")
    if suite == "linux-ufs2-namespace" and not set(hosts) <= LINUX:
        raise ValueError("UFS2 namespace development selection requires Linux hosts")
    if suite in {"linux-hammer2", "linux-zfs", "linux-apfs"} and not set(hosts) <= LINUX:
        raise ValueError(f"The {suite} development selection requires Linux hosts")
    if suite == "linux-tagged-mount" and not set(hosts) <= LINUX:
        raise ValueError("tagged mount development selection requires Linux hosts")
    if suite == "linux-wayland" and not set(hosts) <= LINUX:
        raise ValueError("Wayland development selection requires Linux hosts")
    if suite == "distribution" and not set(hosts) <= DISTRIBUTION_CASES.keys():
        raise ValueError("distribution development requires an implemented native distribution case for every selected host")
    if suite in {"openbsd", "openbsd-device-storage", "openbsd-reboot"} and set(hosts) != {"openbsd"}:
        raise ValueError("OpenBSD development selection requires the OpenBSD host")
    if suite in {"netbsd", "netbsd-wedge", "netbsd-reboot"} and set(hosts) != {"netbsd"}:
        raise ValueError("NetBSD development selection requires the NetBSD host")
    if suite in {'dragonfly-platform', 'dragonfly-device', 'dragonfly-reboot'} and set(hosts) != {'dragonflybsd'}:
        raise ValueError('DragonFly platform development requires the DragonFly BSD host')
    if (suite in {"macos-images", "macos-reopen", "macos-platform", "macos-storage",
                  "macos-directory", "macos-preferences", "macos-startup"} and set(hosts) != {"macos"}):
        raise ValueError("Mac development selection requires the macOS host")
    if suite == "dragonfly-abi":
        if list(hosts) != ["dragonflybsd"]:
            raise ValueError("DragonFly Go ABI selection requires the DragonFly host")
        selected = ["dragonflybsd"]
        catalog, rows = {"schema": 1, "recipes": {}}, []
    else:
        catalog, rows = pilot_catalog(hosts, lockfile_sha256, registered)
        selected = sorted({row["host"] for row in rows})
    if suite == "smoke":
        return catalog, rows
    catalog["kind"] = next(kind for kind, selection in CATALOG_SUITES.items() if selection == suite)
    for host in selected:
        available = registered.get(host, set()) if isinstance(registered, dict) else registered
        additions = []
        if suite in {'freebsd-reboot', 'openbsd-reboot', 'dragonfly-reboot'}:
            additions.append(bsd_veracrypt_reboot_recipe(host))
        if suite == 'freebsd-reboot':
            additions.extend(freebsd_reboot_recipe(identifier) for identifier in ('F06', 'V10'))
            additions.extend(freebsd_directory_reboot_recipe(backend) for backend in FREEBSD_PREFERENCES_BACKENDS)
        if suite == 'linux-reboot':
            additions.extend(linux_reboot_recipe(host, backend=backend) for backend in LINUX_REBOOT_BACKENDS)
            additions.extend(linux_directory_reboot_recipe(host, backend) for backend in DIRECTORY_ENGINES)
        if suite == 'netbsd-reboot':
            additions.extend((netbsd_reboot_recipe(), netbsd_directory_reboot_recipe(), netbsd_reboot_recipe('N06')))
        if suite == 'openbsd-reboot':
            additions.extend((openbsd_reboot_recipe(), openbsd_directory_reboot_recipe(), openbsd_raid1c_reboot_recipe()))
        if suite == 'dragonfly-reboot':
            additions.extend((dragonfly_reboot_recipe(), dragonfly_combined_reboot_recipe()))
            additions.extend(dragonfly_directory_reboot_recipe(backend) for backend in DIRECTORY_ENGINES)
        if suite == "dragonfly-abi":
            additions.append(dragonfly_abi_recipe(lockfile_sha256))
        if suite == "regression":
            if host != 'macos':
                additions.append(bounded_close_recipe(host))
            if host in STORAGE_HOSTS:
                additions.append(sqlite_profile_recipe(host))
            if host in LINUX:
                additions.extend(linux_folder_recovery_recipe(host, backend) for backend in DIRECTORY_ENGINES)
                additions.append(linux_busy_recipe(host, identifier='R04'))
                additions.append(directory_credential_recipe(linux_preferences_recipe(host, 'cryfs')))
                additions.extend(linux_keyfile_regression_recipe(host, backend) for backend in ('luks', 'luks1', 'veracrypt'))
            additions.append(desktop_handoff_recipe(host))
            if host in BSD_STORAGE_HOSTS:
                additions.append(bsd_busy_recipe(host, identifier='R04'))
            if host in BSD_VERACRYPT_ROUTES:
                additions.append(bsd_veracrypt_keyfile_recipe(host))
            if host == 'netbsd':
                preferences = netbsd_preferences_recipe()
                additions.extend((preferences, netbsd_worker_loss_recipe(), directory_credential_recipe(preferences)))
            if host == 'openbsd':
                preferences = openbsd_preferences_recipe()
                additions.extend((preferences, openbsd_worker_loss_recipe(), directory_credential_recipe(preferences)))
            if host == 'dragonflybsd':
                additions.extend(dragonfly_preferences_recipe(backend) for backend in DIRECTORY_ENGINES)
                additions.extend(dragonfly_worker_loss_recipe(backend) for backend in DIRECTORY_ENGINES)
                additions.append(dragonfly_credential_recipe())
                additions.append(dragonfly_keyfile_regression_recipe())
        if host == 'freebsd' and suite in {'regression', 'freebsd-profile'}:
            additions.extend(freebsd_preferences_recipe(backend) for backend in FREEBSD_PREFERENCES_BACKENDS)
            if suite == 'regression':
                additions.extend(freebsd_worker_loss_recipe(backend) for backend in DIRECTORY_ENGINES)
                additions.append(directory_credential_recipe(freebsd_preferences_recipe('cryfs')))
                additions.append(freebsd_keyfile_regression_recipe())
        if suite == "linux-btrfs":
            for backend in ('luks', 'veracrypt'):
                additions.extend((linux_btrfs_recipe(host, backend=backend), linux_duplicate_recipe(host, backend=backend),
                                  linux_busy_recipe(host, backend=backend), linux_luks_refusal_recipe(host, backend=backend)))
                additions.append(luks_device_recipe(host, 'btrfs', backend=backend))
            additions.append(storage_options_recipe(host))
        if suite == "linux-luks1":
            additions.extend((linux_btrfs_recipe(host, backend="luks1"),
                              linux_luks_refusal_recipe(host, backend="luks1"),
                              linux_duplicate_recipe(host, backend="luks1"),
                              linux_busy_recipe(host, backend="luks1")))
            additions.extend(linux_block_file_recipe(host, filesystem, backend="luks1")
                             for filesystem in ("ext4", "xfs"))
            additions.extend(luks_device_recipe(host, filesystem, backend='luks1')
                             for filesystem in ('btrfs', 'ext4', 'xfs'))
        if suite in ("linux-ext4", "linux-xfs"):
            filesystem = suite.removeprefix("linux-")
            for backend in ('luks', 'veracrypt'):
                additions.extend((linux_block_file_recipe(host, filesystem, backend=backend),
                                  luks_device_recipe(host, filesystem, backend=backend)))
        if suite == "linux-create-refusal":
            additions.extend(linux_destination_recipe(host, backend, privilege)
                             for backend, privilege in LINUX_DESTINATION_ROUTES)
            additions.extend(linux_directory_refusal_recipe(host, backend) for backend in DIRECTORY_ENGINES)
        if suite == 'freebsd-profile':
            additions.extend(freebsd_geli_recipe(filesystem) for filesystem in FREEBSD_GELI_FILESYSTEMS)
            additions.extend(freebsd_guardian_file_recipe(backend, filesystem, source) for backend in FREEBSD_GUARDIAN_BACKENDS
                             for filesystem in FREEBSD_GUARDIAN_FILESYSTEMS for source in ("file", "device"))
            additions.append(freebsd_reader_recipe())
            additions.extend(freebsd_geli_metadata_recipe(credential) for credential in ('passphrase', 'keyfile'))
            additions.append(freebsd_cryptomator_recipe())
        if suite == 'freebsd-device-storage':
            additions.extend(freebsd_guardian_storage_recipe(backend, filesystem, 'device')
                             for backend in FREEBSD_GUARDIAN_BACKENDS for filesystem in FREEBSD_GUARDIAN_FILESYSTEMS)
            additions.extend(freebsd_guardian_storage_recipe(backend, filesystem, 'device')
                             for backend in FREEBSD_GUARDIAN_BACKENDS for filesystem in FREEBSD_NATIVE_PARTITIONS)
        if suite == "openbsd":
            additions.append(openbsd_cryfs_recipe())
            additions.extend((openbsd_raid1c_lifecycle_recipe(), openbsd_raid1c_input_refusal_recipe()))
            additions.extend(openbsd_raid1c_survivor_recipe(route) for route in SURVIVOR_SLOTS)
            additions.extend(openbsd_reader_recipe(filesystem, identifier)
                             for filesystem in READER_TOOLS for identifier in ("V03", "O05"))
        if suite == "netbsd":
            additions.extend((netbsd_ntfs_recipe(), netbsd_cryfs_namespace_recipe(), netbsd_mapping_recipe(),
                              netbsd_cgd_metadata_recipe()))
        if suite in {"netbsd", "netbsd-wedge"}:
            additions.append(netbsd_partition_recipe())
            additions.extend(netbsd_partition_recipe('V01', filesystem=filesystem)
                             for filesystem in ('ufs1', 'ufs2', *CGD_DISKLABEL_MOUNTS))
        if suite == 'openbsd-device-storage':
            additions.extend(openbsd_crypto_disk_recipe(filesystem, backend=backend)
                             for backend in ('softraid', 'raid1c') for filesystem in OPENBSD_CRYPTO_DISK_FILESYSTEMS)
            additions.extend(bsd_veracrypt_lifecycle_recipe('openbsd', filesystem=filesystem, assigned=True)
                             for filesystem in ('ufs1', None, *OPENBSD_EXCHANGE_TOOLS))
        if suite == 'netbsd-wedge':
            additions.extend(bsd_file_lifecycle_recipe(host, filesystem=filesystem) for filesystem in CGD_DISKLABEL_MOUNTS)
        if suite in {"macos-images", "macos-reopen"}:
            additions.extend(macos_image_recipe(backend) for backend in MACOS_IMAGE_BACKENDS)
        if suite == 'macos-images':
            additions.extend(macos_image_metadata_recipe(backend) for backend in MACOS_IMAGE_BACKENDS)
            additions.extend(macos_veracrypt_profile_recipe(cipher, credential) for cipher in VERACRYPT_CIPHERS
                             for credential in VERACRYPT_CREDENTIALS)
        if suite == 'macos-storage':
            additions.extend(macos_image_storage_recipe(backend) for backend in MACOS_IMAGE_BACKENDS)
            additions.extend(macos_image_storage_recipe('apple', filesystem) for filesystem in ('exfat', 'fat32', 'ntfs', 'zfs'))
            additions.extend(macos_veracrypt_storage_recipe(filesystem) for filesystem in MACOS_VERACRYPT_FILESYSTEMS)
            additions.extend(macos_ext4_storage_recipe(backend) for backend in MACOS_EXT4_BACKENDS)
            additions.extend(macos_partition_storage_recipe(backend) for backend in MACOS_PARTITION_BACKENDS)
            additions.extend(macos_directory_storage_recipe(backend, filesystem)
                             for backend in DIRECTORY_ENGINES for filesystem in MACOS_DIRECTORY_FILESYSTEMS)
        if suite == "macos-reopen":
            additions.extend(macos_reopen_recipe(backend) for backend in MACOS_IMAGE_BACKENDS)
            additions.extend(macos_directory_recipe(backend) for backend in MACOS_DIRECTORY_ROUTES)
            additions.append(macos_ufs_rename_recipe())
            additions.extend(macos_fuse_reopen_recipe(backend) for backend in MACOS_FUSE_REOPEN_BACKENDS)
        if suite == "macos-platform":
            additions.extend(macos_guardian_recipe(filesystem, negative) for filesystem in MACOS_GUARDIAN_ROUTES
                             for negative in (False, True))
            additions.extend((macos_ufs_rename_recipe(), macos_ufs_rename_recipe(negative=True), macos_device_policy_recipe()))
        if suite in {"macos-platform", "macos-directory"}:
            additions.extend(macos_directory_recipe(backend) for backend in MACOS_DIRECTORY_ROUTES)
        if suite == "macos-preferences":
            additions.append(sqlite_profile_recipe(host))
            additions.extend(macos_preferences_recipe(backend) for backend in DIRECTORY_ENGINES)
            additions.extend(macos_worker_loss_recipe(backend) for backend in DIRECTORY_ENGINES)
            preferences = macos_preferences_recipe('cryfs')
            additions.extend((directory_credential_recipe(preferences), macos_credential_refusal_recipe(preferences)))
            additions.extend(macos_keyfile_recipe(negative) for negative in (False, True))
        if suite == "linux-preferences":
            additions.extend(linux_preferences_recipe(host, backend) for backend in DIRECTORY_ENGINES)
        if suite == "linux-directory":
            additions.extend(linux_directory_lifecycle_recipe(host, backend, filesystem)
                             for backend in DIRECTORY_ENGINES for filesystem in DIRECTORY_BACKINGS)
            additions.extend(linux_directory_wrong_credential_recipe(host, backend) for backend in DIRECTORY_ENGINES)
            additions.extend(linux_directory_duplicate_recipe(host, backend) for backend in DIRECTORY_ENGINES)
            additions.extend(linux_directory_busy_recipe(host, backend) for backend in DIRECTORY_ENGINES)
            additions.extend(linux_directory_profile_recipe(host, backend) for backend in DIRECTORY_PROFILE_READERS)
        if suite in {"storage", "implemented"}:
            additions.extend(storage_smoke_recipe(host, identifier) for identifier in ("S03", "S04"))
            if host == "netbsd":
                additions.append(netbsd_recovery_recipe(host))
        if suite in {'bsd-file-storage', 'freebsd-device-storage'}:
            additions.append(bsd_file_lifecycle_recipe(host))
            if host in {'freebsd', 'netbsd', 'openbsd'}:
                additions.append(bsd_file_lifecycle_recipe(host, filesystem='ufs1'))
            if host == 'netbsd':
                additions.extend(bsd_file_lifecycle_recipe(host, filesystem=filesystem) for filesystem in CGD_DISKLABEL_MOUNTS)
            if host in BSD_VERACRYPT_PROFILE_HOSTS:
                additions.append(bsd_veracrypt_lifecycle_recipe(host))
            if host in {'freebsd', 'openbsd'}:
                additions.append(bsd_veracrypt_lifecycle_recipe(host, filesystem='ufs1'))
            if host == 'freebsd':
                additions.extend(bsd_veracrypt_lifecycle_recipe(host, filesystem=kind) for kind in FREEBSD_MD_FILESYSTEM_MOUNTS)
                additions.extend(bsd_file_lifecycle_recipe(host, filesystem=kind) for kind in FREEBSD_MD_FILESYSTEM_MOUNTS)
                additions.extend(freebsd_guardian_storage_recipe(backend, filesystem) for backend in FREEBSD_GUARDIAN_BACKENDS
                                 for filesystem in FREEBSD_GUARDIAN_FILESYSTEMS)
            if host == 'openbsd':
                additions.extend(bsd_file_lifecycle_recipe(host, filesystem=kind) for kind in OPENBSD_EXCHANGE_TOOLS)
                additions.extend(bsd_veracrypt_lifecycle_recipe(host, filesystem=kind) for kind in OPENBSD_EXCHANGE_TOOLS)
                additions.extend(openbsd_raid1c_storage_recipe(filesystem) for filesystem in ('ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS))
            if host == 'dragonflybsd':
                additions.extend(bsd_file_lifecycle_recipe(host, filesystem=filesystem) for filesystem in DRAGONFLY_ENCRYPTED_FUSE)
                additions.extend(bsd_veracrypt_lifecycle_recipe(host, filesystem=filesystem) for filesystem in DRAGONFLY_ENCRYPTED_FUSE)
                additions.extend((bsd_file_lifecycle_recipe(host, filesystem='hammer2'),
                                  dragonfly_luks1_lifecycle_recipe(), dragonfly_veracrypt_lifecycle_recipe(),
                                  dragonfly_veracrypt_lifecycle_recipe('Y02'),
                                  bsd_veracrypt_lifecycle_recipe(host, filesystem='ufs1'),
                                  bsd_veracrypt_lifecycle_recipe(host, filesystem='fat32'),
                                  dragonfly_fat32_recipe()))
        if suite == 'bsd-directory-storage':
            if host == 'freebsd':
                additions.extend(freebsd_directory_lifecycle_recipe(backend, filesystem)
                                 for filesystem in ('ufs1', 'ufs2', 'ext4', 'hammer2', 'zfs')
                                 for backend in FREEBSD_PREFERENCES_BACKENDS)
                additions.extend(freebsd_directory_lifecycle_recipe(backend, filesystem)
                                 for filesystem in FREEBSD_FUSE_BACKINGS for backend in DIRECTORY_ENGINES)
            elif host == 'dragonflybsd':
                additions.append(dragonfly_go_replacement_recipe())
                additions.extend(dragonfly_directory_lifecycle_recipe(backend, filesystem)
                                 for filesystem in DRAGONFLY_PLAIN_BACKINGS for backend in DIRECTORY_ENGINES)
            elif host == 'netbsd':
                additions.extend(netbsd_directory_lifecycle_recipe(filesystem) for filesystem in NETBSD_PLAIN_BACKINGS)
            else:
                additions.extend(openbsd_directory_lifecycle_recipe(filesystem) for filesystem in OPENBSD_PLAIN_BACKINGS)
        if suite == 'dragonfly-platform':
            additions.extend((dragonfly_luks1_lifecycle_recipe(), dragonfly_veracrypt_lifecycle_recipe(),
                              dragonfly_veracrypt_lifecycle_recipe('Y02'),
                              dragonfly_go_replacement_recipe(), dragonfly_fat32_recipe()))
            additions.extend(dragonfly_go_backing_recipe(filesystem) for filesystem in DRAGONFLY_PLAIN_BACKINGS)
            additions.extend(dragonfly_folder_lifecycle_recipe(backend, variant)
                             for backend in DIRECTORY_ENGINES for variant in FOLDER_VARIANTS)
            additions.extend(dragonfly_worker_loss_recipe(backend) for backend in DIRECTORY_ENGINES)
        if suite == 'dragonfly-device':
            additions.append(bsd_file_lifecycle_recipe(host))
            additions.extend(bsd_veracrypt_lifecycle_recipe(host, identifier, assigned=assigned)
                             for identifier in ('V01', 'Y02') for assigned in (False, True))
            additions.extend(dragonfly_luks1_partition_recipe(filesystem)
                             for filesystem in ('ufs1', 'hammer2', *DRAGONFLY_ENCRYPTED_FUSE))
            additions.extend(bsd_file_lifecycle_recipe(host, filesystem=filesystem)
                             for filesystem in ('hammer2', *DRAGONFLY_ENCRYPTED_FUSE))
            additions.extend(bsd_veracrypt_lifecycle_recipe(host, filesystem=filesystem, assigned=assigned)
                             for filesystem in ('ufs1', *DRAGONFLY_ENCRYPTED_FUSE) for assigned in (False, True))
            additions.extend(dragonfly_directory_lifecycle_recipe(backend, filesystem)
                             for filesystem in DRAGONFLY_PLAIN_BACKINGS for backend in DIRECTORY_ENGINES)
            additions.extend(dragonfly_directory_lifecycle_recipe(backend, assigned=True) for backend in DIRECTORY_ENGINES)
        if suite in {"policy", "implemented"} and host in LINUX:
            additions.extend(linux_create_policy_recipe(host, filesystem) for filesystem in POLICY_FILESYSTEMS)
            additions.append(linux_device_policy_recipe(host))
        if suite == 'linux-force':
            additions.extend(linux_force_recipe(host, credential) for credential in FORCE_CREDENTIALS)
        if suite == "linux-keyslots":
            additions.extend(linux_keyslots_recipe(host, backend) for backend in ("luks1", "luks"))
            additions.extend(keyslot_payload_recipe(host, backend) for backend in ("luks1", "luks"))
        if suite == 'linux-luks-metadata':
            additions.extend(linux_metadata_recipe(host, *profile) for profile in METADATA_PROFILES)
        if suite in {'dragonfly-luks1-metadata', 'dragonfly-disk-metadata'}:
            additions.extend(dragonfly_luks1_profile_recipe(cipher, credential) for cipher in DRAGONFLY_LUKS1_CIPHERS
                             for credential in DRAGONFLY_LUKS1_CREDENTIALS)
        if suite == 'openbsd-softraid-metadata':
            additions.extend((openbsd_softraid_metadata_recipe(), openbsd_raid1c_metadata_recipe()))
        if suite == 'linux-veracrypt-metadata':
            additions.extend(linux_metadata_recipe(host, *profile) for profile in VERACRYPT_METADATA_PROFILES)
        if suite in {'bsd-veracrypt-metadata', 'dragonfly-disk-metadata'}:
            additions.extend(bsd_veracrypt_profile_recipe(host, cipher, credential) for cipher in VERACRYPT_CIPHERS
                             for credential in VERACRYPT_CREDENTIALS)
        if suite == 'linux-userspace-luks':
            additions.extend(linux_userspace_file_recipe(host, filesystem, backend)
                             for backend in ('luks', 'luks1') for filesystem in USERSPACE_FILESYSTEMS)
        if suite == 'linux-userspace-veracrypt':
            additions.extend(linux_userspace_file_recipe(host, filesystem) for filesystem in USERSPACE_FILESYSTEMS)
            additions.extend(linux_userspace_veracrypt_recipe(host, identifier) for identifier in ('V04', 'V05', 'V06'))
        if suite == 'directory-metadata':
            if host in LINUX:
                additions.extend(linux_directory_profile_recipe(host, backend) for backend in DIRECTORY_PROFILE_READERS)
            elif host == 'netbsd':
                additions.append(netbsd_cryfs_profile_recipe())
            elif host == 'macos':
                additions.extend(macos_directory_profile_recipe(backend) for backend in DIRECTORY_PROFILE_READERS)
            elif host == 'freebsd':
                additions.extend(freebsd_directory_profile_recipe(backend) for backend in DIRECTORY_PROFILE_READERS)
                additions.extend(freebsd_pefs_metadata_recipe(credential) for credential in ('passphrase', 'keyfile'))
            elif host == 'openbsd':
                additions.append(openbsd_cryfs_profile_recipe())
            elif host == 'dragonflybsd':
                additions.extend(dragonfly_directory_profile_recipe(backend) for backend in DIRECTORY_PROFILE_READERS)
        if suite in {'storage-options', 'bsd-file-refusals'}:
            if host in BSD_PASSPHRASE_ROUTES:
                additions.append(bsd_passphrase_refusal_recipe(host))
            if host == 'openbsd':
                additions.extend((openbsd_raid1c_passphrase_recipe(), openbsd_raid1c_duplicate_recipe(), openbsd_raid1c_busy_recipe()))
            if host in BSD_VERACRYPT_ROUTES:
                additions.extend(bsd_veracrypt_refusal_recipe(host, identifier) for identifier in ('V04', 'V05', 'V06'))
            if host in BSD_STORAGE_HOSTS:
                additions.append(storage_case_recipe(host, 'V05'))
                additions.append(storage_case_recipe(host, 'V06'))
            if host in BSD_DESTINATION_ROUTES:
                additions.extend(bsd_destination_recipe(host, backend) for backend in BSD_DESTINATION_ROUTES[host])
        if suite == 'storage-options':
            additions.append(storage_options_recipe(host))
            if host == 'macos':
                additions.extend(macos_storage_refusal_recipe(key) for key in refusal_scope_keys(host) if '/V08/' not in key)
            directory_fixtures = []
            if host == 'freebsd':
                directory_fixtures = [freebsd_preferences_recipe(backend) for backend in FREEBSD_PREFERENCES_BACKENDS]
            elif host == 'netbsd':
                directory_fixtures = [netbsd_preferences_recipe()]
            elif host == 'openbsd':
                directory_fixtures = [openbsd_preferences_recipe()]
            elif host == 'dragonflybsd':
                directory_fixtures = [dragonfly_preferences_recipe(backend) for backend in DIRECTORY_ENGINES]
            for fixture in directory_fixtures:
                additions.extend((directory_wrong_credential_recipe(fixture), directory_duplicate_recipe(fixture),
                                  directory_busy_recipe(fixture), directory_destination_recipe(fixture)))
        if suite == "linux-cross-mode":
            additions.append(cross_mode_recipe(host))
        if suite == "linux-ufs2-namespace":
            additions.append(storage_case_recipe(host, "L05"))
            additions.extend(storage_case_recipe(host, 'V01', filesystem='ufs2', backend=backend)
                             for backend in ('luks', 'luks1', 'veracrypt'))
            additions.extend(luks_device_recipe(host, 'ufs2', backend=backend)
                             for backend in ('luks', 'luks1', 'veracrypt'))
            additions.extend(linux_directory_lifecycle_recipe(host, backend, 'ufs2', identifier='L05')
                             for backend in DIRECTORY_ENGINES)
        if suite == "linux-tagged-mount":
            additions.append(tagged_mount_recipe(host))
        if suite == "linux-ntfs":
            additions.append(storage_case_recipe(host, 'L04'))
            additions.extend(storage_case_recipe(host, 'V01', filesystem='ntfs', backend=backend)
                             for backend in ('luks', 'luks1', 'veracrypt'))
        if suite == "linux-exfat":
            additions.extend(linux_block_file_recipe(host, 'exfat', backend=backend) for backend in ('luks', 'luks1', 'veracrypt'))
        if suite in {'linux-ntfs', 'linux-exfat'}:
            filesystem = suite.removeprefix('linux-')
            additions.extend(linux_directory_lifecycle_recipe(host, backend, filesystem) for backend in DIRECTORY_ENGINES)
            additions.extend(luks_device_recipe(host, filesystem, backend=backend) for backend in ('luks', 'luks1', 'veracrypt'))
        if suite in {'linux-hammer2', 'linux-zfs', 'linux-apfs'}:
            filesystem = suite.removeprefix('linux-')
            for backend in ('luks', 'luks1', 'veracrypt'):
                additions.extend((linux_block_file_recipe(host, filesystem, backend=backend),
                                  luks_device_recipe(host, filesystem, backend=backend)))
            additions.extend(linux_directory_lifecycle_recipe(host, backend, filesystem) for backend in DIRECTORY_ENGINES)
        if suite == "linux-wayland":
            additions.append(wayland_recipe(host))
        if suite == "distribution":
            additions.append(gentoo_device_recipe() if host == "gentoo" else storage_case_recipe(host, DISTRIBUTION_CASES[host]))
            if host in UFS1_FILE_PACKAGES:
                additions.extend(storage_case_recipe(host, 'V01', filesystem='ufs1', backend=backend)
                                 for backend in ('luks', 'luks1', 'veracrypt'))
                additions.extend(luks_device_recipe(host, 'ufs1', backend=backend) for backend in ('luks', 'luks1', 'veracrypt'))
            additions.extend(linux_directory_lifecycle_recipe(host, backend, 'ufs1') for backend in DIRECTORY_ENGINES)
        if suite in {"frontend", "implemented"}:
            additions.extend([helper_smoke_recipe(host), credential_smoke_recipe(host), desktop_smoke_recipe(host)])
            additions.append(desktop_storage_recipe(host))
            if host == 'macos':
                additions.append(macos_desktop_mismatch_recipe())
            else:
                additions.append(desktop_mismatch_recipe(host))
        if suite == "macos-startup":
            additions.append(macos_desktop_recipe(host))
        if suite in {"file", "implemented"}:
            additions.extend(factory(host) for factory in (
                age_recipient_recipe, gpg_passphrase_recipe, gpg_recipient_recipe,
                gpg_mixed_recipe, cms_shared_recipe, cms_recipient_recipe, cms_mixed_recipe))
            additions.extend(factory(host, backend)
                             for factory in (file_output_recipe, file_truncated_recipe)
                             for backend in ("age", "gnupg", "openssl"))
            additions.extend(file_dependencies_recipe(host, backend) for backend in ("gnupg", "openssl"))
        for recipe in additions:
            if recipe["operation"] not in available:
                raise ValueError("development operation is not implemented: " + recipe["operation"])
            case_key(recipe["key"])
            for item in recipe["assertions"]:
                fields(item, "id comparison expected")
                slug(item["id"])
                validate_expected(item["comparison"], item["expected"])
            recipe_sha256 = hashlib.sha256(json_bytes(recipe)).hexdigest()
            catalog["recipes"][recipe_sha256] = recipe
            rows.append({name: recipe[name] for name in ("key", "id", "host", "suite", "requires")} |
                        {"recipe_sha256": recipe_sha256, "assertions": [item["id"] for item in recipe["assertions"]]})
    return catalog, sorted(rows, key=lambda row: row["key"])
