"""Admit only native case operations that have an implemented OS adapter."""

import hashlib
from pathlib import Path

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.file_crypto.age_passphrase import age_passphrase
from lurker_lab.suites.file_crypto.age_recipients import age_recipients
from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import OPERATION as BSD_VERACRYPT_KEYFILE, ROUTES as BSD_VERACRYPT_ROUTES, bsd_veracrypt_keyfile_case
from lurker_lab.suites.bsd.bsd_veracrypt_profile import HOSTS as BSD_VERACRYPT_PROFILE_HOSTS, OPERATION as BSD_VERACRYPT_PROFILE, bsd_veracrypt_profile_case
from lurker_lab.suites.bsd.bsd_veracrypt_refusal import OPERATION as BSD_VERACRYPT_REFUSAL, bsd_veracrypt_refusal_case
from lurker_lab.suites.bsd.bsd_veracrypt_reboot import OPERATION as BSD_VERACRYPT_REBOOT, bsd_veracrypt_reboot_case
from lurker_lab.suites.file_crypto.gpg_passphrase import gpg_passphrase
from lurker_lab.suites.file_crypto.gpg_recipients import gpg_recipients
from lurker_lab.suites.file_crypto.gpg_mixed import gpg_mixed
from lurker_lab.suites.file_crypto.cms_shared import cms_shared
from lurker_lab.suites.file_crypto.cms_recipients import cms_recipients
from lurker_lab.suites.file_crypto.cms_mixed import cms_mixed
from lurker_lab.suites.file_crypto.file_output import file_output
from lurker_lab.suites.file_crypto.file_truncated import file_truncated
from lurker_lab.suites.file_crypto.file_dependencies import file_dependencies
from lurker_lab.suites.interfaces.helper_smoke import helper_smoke
from lurker_lab.suites.interfaces.credential_smoke import credential_smoke
from lurker_lab.suites.desktop.desktop_smoke import desktop_smoke
from lurker_lab.suites.desktop.desktop_mismatch import desktop_mismatch
from lurker_lab.suites.macos.macos_desktop_mismatch import macos_desktop_mismatch
from lurker_lab.suites.desktop.desktop_storage import desktop_storage
from lurker_lab.suites.desktop.wayland_desktop import run_wayland_desktop
from lurker_lab.suites.packages.deb_install import cycle_deb, install_deb
from lurker_lab.suites.packages.arch_install import cycle_arch, install_arch
from lurker_lab.suites.packages.gentoo_install import cycle_gentoo, install_gentoo
from lurker_lab.suites.packages.gentoo_device_case import gentoo_ufs1_device
from lurker_lab.suites.freebsd.freebsd_smoke import cli_smoke as freebsd_cli_smoke
from lurker_lab.suites.freebsd.freebsd_backing_case import CRYFS_OPERATION as FREEBSD_CRYFS, OPERATION as FREEBSD_PEFS, freebsd_backing_case
from lurker_lab.suites.freebsd.freebsd_cryptomator_case import OPERATION as FREEBSD_CRYPTOMATOR, freebsd_cryptomator_case
from lurker_lab.suites.freebsd.freebsd_guardian_file import OPERATION as FREEBSD_GUARDIAN_FILE, freebsd_guardian_file_case
from lurker_lab.suites.freebsd.freebsd_guardian_file import DEVICE_OPERATION as FREEBSD_GUARDIAN_DEVICE
from lurker_lab.suites.freebsd.freebsd_guardian_storage import (GELI_PARTITION_OPERATION, OPERATION as FREEBSD_GUARDIAN_STORAGE, VERACRYPT_PARTITION_OPERATION,
                                       freebsd_guardian_storage_case)
from lurker_lab.suites.dragonfly.dragonfly_smoke import cli_smoke as dragonfly_cli_smoke
from lurker_lab.suites.dragonfly.dragonfly_abi import OPERATION as DRAGONFLY_GO_ABI, run_dragonfly_abi
from lurker_lab.suites.dragonfly.dragonfly_fat32_case import OPERATION as DRAGONFLY_FAT32, dragonfly_fat32_case
from lurker_lab.suites.dragonfly.dragonfly_go_replacement import OPERATION as DRAGONFLY_GO_REPLACEMENT, dragonfly_go_replacement_case
from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import bsd_veracrypt_lifecycle_case
from lurker_lab.suites.dragonfly.dragonfly_partition_case import dragonfly_partition_case
from lurker_lab.suites.dragonfly.dragonfly_luks1_case import dragonfly_luks1_profile_case
from lurker_lab.suites.dragonfly.dragonfly_luks1_partition_case import OPERATION as DRAGONFLY_LUKS1_PARTITION, dragonfly_luks1_partition_case
from lurker_lab.suites.dragonfly.dragonfly_luks1_recipe import OPERATION as DRAGONFLY_LUKS1_PROFILE
from lurker_lab.suites.linux.linux_smoke import cli_smoke
from lurker_lab.suites.macos.macos_install import cycle_macos, install_macos
from lurker_lab.suites.macos.macos_smoke import cli_smoke as macos_cli_smoke
from lurker_lab.suites.macos.macos_desktop_smoke import desktop_smoke as macos_desktop_smoke
from lurker_lab.suites.macos.macos_fuse_reopen import BACKENDS as MACOS_FUSE_REOPEN_BACKENDS, macos_fuse_reopen_case
from lurker_lab.suites.macos.macos_keyfile_case import OPERATION as MACOS_KEYFILE, macos_keyfile_case
from lurker_lab.suites.macos.macos_veracrypt_profile import OPERATION as MACOS_VERACRYPT_PROFILE, macos_veracrypt_profile_case
from lurker_lab.suites.macos.macos_image_case import macos_image_case
from lurker_lab.suites.macos.macos_desktop_storage import macos_desktop_storage
from lurker_lab.suites.macos.macos_storage_smoke import macos_storage_smoke
from lurker_lab.suites.macos.macos_image_recipe import OPERATION as MACOS_NATIVE_IMAGE
from lurker_lab.suites.macos.macos_guardian_case import OPERATION as MACOS_NATIVE_GUARDIAN, macos_guardian_case
from lurker_lab.suites.macos.macos_device_refusal import macos_device_policy
from lurker_lab.suites.macos.macos_directory_case import OPERATION as MACOS_DIRECTORY_BACKING, macos_directory_case
from lurker_lab.suites.macos.macos_directory_storage import OPERATION as MACOS_DIRECTORY_STORAGE, macos_directory_storage_case
from lurker_lab.suites.macos.macos_preferences import OPERATION as MACOS_PREFERENCES, macos_preferences_case
from lurker_lab.suites.linux.linux_directory_lifecycle import OPERATION as LINUX_DIRECTORY_LIFECYCLE, linux_directory_lifecycle_case
from lurker_lab.suites.linux.linux_directory_reboot import OPERATION as LINUX_DIRECTORY_REBOOT, linux_directory_reboot_case
from lurker_lab.suites.linux.linux_directory_busy import OPERATION as LINUX_DIRECTORY_BUSY, linux_directory_busy_case
from lurker_lab.suites.linux.linux_directory_duplicate import OPERATION as LINUX_DIRECTORY_DUPLICATE, linux_directory_duplicate_case
from lurker_lab.suites.linux.linux_directory_refusal import OPERATION as LINUX_DIRECTORY_REFUSAL, linux_directory_refusal_case
from lurker_lab.suites.linux.linux_directory_wrong_credential import (OPERATION as LINUX_DIRECTORY_WRONG_CREDENTIAL,
                                                linux_directory_wrong_credential_case)
from lurker_lab.suites.linux.linux_folder_recovery import OPERATION as LINUX_FOLDER_RECOVERY, linux_folder_recovery_case
from lurker_lab.suites.linux.linux_preferences import OPERATION as LINUX_PREFERENCES, linux_preferences_case
from lurker_lab.suites.linux.linux_directory_profile import OPERATION as LINUX_DIRECTORY_PROFILE, linux_directory_profile_case
from lurker_lab.suites.linux.linux_userspace_file import OPERATION as USERSPACE_VERACRYPT_FILE, linux_userspace_file_case
from lurker_lab.suites.linux.linux_userspace_veracrypt import OPERATION as USERSPACE_VERACRYPT_REFUSAL, linux_userspace_veracrypt_case
from lurker_lab.suites.freebsd.freebsd_preferences import OPERATION as FREEBSD_PREFERENCES, freebsd_preferences_case
from lurker_lab.suites.freebsd.freebsd_reboot_case import OPERATION as FREEBSD_REBOOT, freebsd_reboot_case
from lurker_lab.suites.dragonfly.dragonfly_reboot_recipe import OPERATION as DRAGONFLY_REBOOT
from lurker_lab.suites.dragonfly.dragonfly_combined_reboot import OPERATION as DRAGONFLY_COMBINED_REBOOT, dragonfly_combined_reboot_case
from lurker_lab.suites.dragonfly.dragonfly_directory_reboot import OPERATION as DRAGONFLY_DIRECTORY_REBOOT, dragonfly_directory_reboot_case
from lurker_lab.suites.freebsd.freebsd_directory_reboot import OPERATION as FREEBSD_DIRECTORY_REBOOT, freebsd_directory_reboot_case
from lurker_lab.suites.linux.linux_reboot_case import dragonfly_reboot_case, linux_reboot_case, netbsd_reboot_case, openbsd_reboot_case
from lurker_lab.suites.linux.linux_reboot_recipe import OPERATION as LINUX_REBOOT
from lurker_lab.suites.dragonfly.dragonfly_preferences import OPERATION as DRAGONFLY_PREFERENCES, dragonfly_preferences_case
from lurker_lab.suites.dragonfly.dragonfly_folder_lifecycle import OPERATION as DRAGONFLY_FOLDER_LIFECYCLE, dragonfly_folder_lifecycle_case
from lurker_lab.suites.macos.macos_reopen import OPERATION as MACOS_NATIVE_REOPEN, macos_reopen_case
from lurker_lab.suites.macos.macos_image_storage import OPERATION as MACOS_IMAGE_STORAGE, macos_image_storage_case
from lurker_lab.suites.macos.macos_ext4_storage import OPERATION as MACOS_EXT4_STORAGE, macos_ext4_storage_case
from lurker_lab.suites.macos.macos_veracrypt_storage import OPERATION as MACOS_VERACRYPT_STORAGE, macos_veracrypt_storage_case
from lurker_lab.suites.macos.macos_partition_storage import OPERATION as MACOS_PARTITION_STORAGE, macos_partition_storage_case
from lurker_lab.suites.macos.macos_ufs_rename import OPERATION as MACOS_UFS_RENAME, macos_ufs_rename_case
from lurker_lab.suites.netbsd.netbsd_install import cycle_netbsd, install_netbsd
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_case import netbsd_cgd_metadata_case
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_recipe import OPERATION as NETBSD_CGD_METADATA
from lurker_lab.suites.netbsd.netbsd_directory_reboot import OPERATION as NETBSD_DIRECTORY_REBOOT, netbsd_directory_reboot_case
from lurker_lab.suites.netbsd.netbsd_reboot_recipe import OPERATION as NETBSD_REBOOT
from lurker_lab.suites.openbsd.openbsd_directory_reboot import OPERATION as OPENBSD_DIRECTORY_REBOOT, openbsd_directory_reboot_case
from lurker_lab.suites.openbsd.openbsd_reboot_recipe import OPERATION as OPENBSD_REBOOT
from lurker_lab.suites.netbsd.netbsd_partition_case import OPERATION as NETBSD_CGD_PARTITION, netbsd_partition_case
from lurker_lab.suites.netbsd.netbsd_smoke import cli_smoke as netbsd_cli_smoke
from lurker_lab.suites.openbsd.openbsd_install import cycle_openbsd, install_openbsd
from lurker_lab.suites.openbsd.openbsd_cryfs_case import openbsd_cryfs_case
from lurker_lab.suites.openbsd.openbsd_cryfs_recipe import OPERATION as OPENBSD_CRYFS_AUTHORIZATION
from lurker_lab.suites.openbsd.openbsd_crypto_disk_case import OPERATION as OPENBSD_CRYPTO_DEVICE, RAID1C_DEVICE as OPENBSD_RAID1C_DEVICE, openbsd_crypto_disk_case
from lurker_lab.suites.openbsd.openbsd_preferences import OPERATION as OPENBSD_PREFERENCES, openbsd_preferences_case
from lurker_lab.suites.openbsd.openbsd_raid1c_case import openbsd_raid1c_case
from lurker_lab.suites.openbsd.openbsd_raid1c_reboot import openbsd_raid1c_reboot_case
from lurker_lab.suites.openbsd.openbsd_raid1c_recipe import (OPERATION as OPENBSD_RAID1C_METADATA, REFUSAL_OPERATION as OPENBSD_RAID1C_REFUSAL,
                                    REBOOT_OPERATION as OPENBSD_RAID1C_REBOOT)
from lurker_lab.suites.openbsd.openbsd_softraid_case import openbsd_softraid_metadata_case
from lurker_lab.suites.openbsd.openbsd_softraid_recipe import OPERATION as OPENBSD_SOFTRAID_METADATA
from lurker_lab.suites.openbsd.openbsd_veracrypt_partition_case import openbsd_veracrypt_partition_case
from lurker_lab.suites.bsd.bsd_reader_case import bsd_reader_case
from lurker_lab.suites.bsd.bsd_reader_recipe import FREEBSD as FREEBSD_READER_IMPORT, OPENBSD as OPENBSD_READER_IMPORT
from lurker_lab.suites.openbsd.openbsd_smoke import cli_smoke as openbsd_cli_smoke
from lurker_lab.suites.packages.pkg_install import cycle_pkg, install_pkg
from lurker_lab.suites.planning.reboot_policy import OPERATION as GUEST_REBOOT_POLICY, guest_reboot_policy
from lurker_lab.suites.packages.rpm_install import cycle_rpm, install_rpm
from .workspace import script_tests, workspace_check, workspace_tests
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.storage.storage_smoke import installed_storage_smoke, linux_storage_smoke
from lurker_lab.suites.freebsd.freebsd_storage_smoke import freebsd_storage_smoke
from lurker_lab.suites.freebsd.freebsd_geli_case import freebsd_geli_profile_case
from lurker_lab.suites.freebsd.freebsd_geli_recipe import OPERATION as FREEBSD_GELI_PROFILE
from lurker_lab.suites.netbsd.netbsd_storage_smoke import netbsd_storage_smoke
from lurker_lab.suites.netbsd.netbsd_mapping_case import netbsd_mapping_case
from lurker_lab.suites.netbsd.netbsd_mapping_recipe import OPERATION as NETBSD_CRYFS_MAPPING
from lurker_lab.suites.netbsd.netbsd_preferences import OPERATION as NETBSD_PREFERENCES, netbsd_preferences_case
from lurker_lab.suites.linux.linux_create_policy import linux_create_policy
from lurker_lab.suites.linux.linux_destination_recipe import OPERATION as LINUX_CREATE_REFUSAL
from lurker_lab.suites.linux.linux_destination_refusal import linux_destination_refusal
from lurker_lab.suites.linux.linux_device_policy import linux_device_policy
from lurker_lab.suites.linux.linux_keyslot_payload import OPERATION as LINUX_KEYSLOT_PAYLOAD, keyslot_payload
from lurker_lab.suites.linux.linux_keyslots import linux_keyslots
from lurker_lab.suites.linux.linux_luks_device import OPERATION as LINUX_LUKS_DEVICE, linux_luks_device
from lurker_lab.suites.linux.linux_metadata import linux_metadata
from lurker_lab.suites.linux.linux_metadata_recipe import OPERATION as LINUX_LUKS_METADATA, VERACRYPT_OPERATION
from lurker_lab.suites.storage.storage_options import storage_option_refusal
from lurker_lab.suites.bsd.bsd_destination_refusal import OPERATION as BSD_DESTINATION_REFUSAL, ROUTES as BSD_DESTINATION_ROUTES, bsd_destination_refusal
from lurker_lab.suites.storage.storage_options_recipe import HOSTS as STORAGE_OPTION_HOSTS, OPERATION as STORAGE_OPTION_REFUSAL
from lurker_lab.suites.linux.linux_cross_mode import cross_mode
from lurker_lab.suites.linux.linux_tagged_mount import tagged_mount


SOURCE = {"workspace-check": workspace_check, "workspace-tests": workspace_tests, "script-tests": script_tests}
FILE = {"age-passphrase": age_passphrase, "age-recipients": age_recipients, "gpg-passphrase": gpg_passphrase,
        "gpg-recipients": gpg_recipients, "gpg-mixed": gpg_mixed, "cms-shared": cms_shared, "cms-recipients": cms_recipients,
        "cms-mixed": cms_mixed, "file-output": file_output, "file-truncated": file_truncated,
        "file-dependencies": file_dependencies}


def supported_operations(host_id):
    if host_id not in HOST_IDS:
        raise ValueError("unknown native case host")
    result = set(SOURCE) | set(FILE) | {"release-build"}
    if host_id in BSD_VERACRYPT_ROUTES:
        result.update({BSD_VERACRYPT_KEYFILE, BSD_VERACRYPT_REFUSAL, BSD_VERACRYPT_REBOOT})
    if host_id in BSD_VERACRYPT_PROFILE_HOSTS:
        result.add(BSD_VERACRYPT_PROFILE)
    if host_id == "dragonflybsd":
        result.update({DRAGONFLY_GO_ABI, DRAGONFLY_FAT32, DRAGONFLY_GO_REPLACEMENT, DRAGONFLY_LUKS1_PROFILE,
                       DRAGONFLY_LUKS1_PARTITION, DRAGONFLY_PREFERENCES, DRAGONFLY_FOLDER_LIFECYCLE, DRAGONFLY_REBOOT,
                       DRAGONFLY_DIRECTORY_REBOOT, DRAGONFLY_COMBINED_REBOOT,
                       'cli-storage', 'helper-storage', 'sqlite-profile', 'desktop-mismatch'})
    result.update({"package-install", "package-cycle", "cli-smoke", "helper-smoke", "credential-smoke"})
    result.add("macos-desktop-smoke" if host_id == "macos" else "desktop-smoke")
    if host_id in STORAGE_OPTION_HOSTS:
        result.add(STORAGE_OPTION_REFUSAL)
    if host_id in BSD_DESTINATION_ROUTES:
        result.add(BSD_DESTINATION_REFUSAL)
    if host_id == "macos":
        result.update({MACOS_NATIVE_IMAGE, MACOS_IMAGE_STORAGE, MACOS_EXT4_STORAGE, MACOS_VERACRYPT_STORAGE,
                       MACOS_PARTITION_STORAGE, MACOS_NATIVE_REOPEN, MACOS_NATIVE_GUARDIAN, MACOS_UFS_RENAME,
                       MACOS_DIRECTORY_BACKING, MACOS_DIRECTORY_STORAGE, MACOS_PREFERENCES, MACOS_KEYFILE,
                       MACOS_VERACRYPT_PROFILE, 'macos-device-policy',
                       'cli-storage', 'helper-storage', 'desktop-storage', 'sqlite-profile', 'macos-desktop-mismatch'})
    else:
        result.update({GUEST_REBOOT_POLICY, "desktop-storage"})
    if host_id == 'freebsd':
        result.update({'cli-storage', 'helper-storage', 'desktop-mismatch', 'sqlite-profile', FREEBSD_GELI_PROFILE, FREEBSD_READER_IMPORT,
                       FREEBSD_PEFS, FREEBSD_CRYFS, FREEBSD_CRYPTOMATOR, FREEBSD_GUARDIAN_FILE, FREEBSD_GUARDIAN_DEVICE,
                       FREEBSD_GUARDIAN_STORAGE, GELI_PARTITION_OPERATION, VERACRYPT_PARTITION_OPERATION,
                       FREEBSD_PREFERENCES, FREEBSD_REBOOT, FREEBSD_DIRECTORY_REBOOT})
    if host_id == 'netbsd':
        result.update({'cli-storage', 'helper-storage', 'desktop-mismatch', 'sqlite-profile', NETBSD_CRYFS_MAPPING, NETBSD_CGD_METADATA,
                       NETBSD_PREFERENCES, NETBSD_CGD_PARTITION, NETBSD_REBOOT, NETBSD_DIRECTORY_REBOOT})
    if host_id == "openbsd":
        result.update({"cli-storage", "helper-storage", "desktop-mismatch", "sqlite-profile", OPENBSD_CRYFS_AUTHORIZATION, OPENBSD_READER_IMPORT,
                       OPENBSD_PREFERENCES, OPENBSD_SOFTRAID_METADATA, OPENBSD_RAID1C_METADATA, OPENBSD_RAID1C_REFUSAL,
                       OPENBSD_CRYPTO_DEVICE, OPENBSD_RAID1C_DEVICE, OPENBSD_REBOOT, OPENBSD_DIRECTORY_REBOOT,
                       OPENBSD_RAID1C_REBOOT})
    if host_id in LINUX:
        result.update({"cli-storage", "helper-storage", "linux-create-policy", "linux-device-policy", "desktop-mismatch",
                       "sqlite-profile", "linux-keyslots", LINUX_KEYSLOT_PAYLOAD,
                       "linux-cross-mode", "linux-ufs2-namespace", "linux-tagged-mount", "wayland-desktop", LINUX_CREATE_REFUSAL,
                       LINUX_LUKS_METADATA, VERACRYPT_OPERATION, LINUX_FOLDER_RECOVERY, LINUX_PREFERENCES, LINUX_DIRECTORY_LIFECYCLE,
                       LINUX_DIRECTORY_REFUSAL, LINUX_DIRECTORY_WRONG_CREDENTIAL, LINUX_DIRECTORY_DUPLICATE,
                       LINUX_DIRECTORY_BUSY, LINUX_DIRECTORY_PROFILE, USERSPACE_VERACRYPT_REFUSAL, USERSPACE_VERACRYPT_FILE,
                       LINUX_LUKS_DEVICE, LINUX_REBOOT, LINUX_DIRECTORY_REBOOT, "linux-ufs1-file"})
    if host_id == "fedora":
        result.add("fedora-ufs2-namespace")
    if host_id == "gentoo":
        result.add("gentoo-ufs1-device")
    if host_id == "debian":
        result.add("debian-ufs2-helper")
    return result


def execute_case(case, context):
    operation = case.recipe["operation"]
    inputs, identity, state = context["inputs"], context["identity"], context["state"]
    if operation not in supported_operations(identity.host_id):
        raise ValueError("native case adapter is not implemented for this host")
    if "assignment" in context and operation in {*SOURCE, DRAGONFLY_GO_ABI, "release-build", "package-install"}:
        raise ValueError("package QA cannot dispatch a source or package creation operation")
    if operation in SOURCE:
        return SOURCE[operation](case, inputs)
    if operation == GUEST_REBOOT_POLICY:
        return guest_reboot_policy(case, identity, context['allow_reboot'])
    if operation == FREEBSD_REBOOT:
        return freebsd_reboot_case(case, context)
    if operation == BSD_VERACRYPT_REBOOT:
        return bsd_veracrypt_reboot_case(case, context)
    if operation == LINUX_REBOOT:
        return linux_reboot_case(case, context)
    if operation == NETBSD_REBOOT:
        return netbsd_reboot_case(case, context)
    if operation == NETBSD_DIRECTORY_REBOOT:
        return netbsd_directory_reboot_case(case, context)
    if operation == OPENBSD_REBOOT:
        return openbsd_reboot_case(case, context)
    if operation == OPENBSD_RAID1C_REBOOT:
        return openbsd_raid1c_reboot_case(case, context)
    if operation == OPENBSD_DIRECTORY_REBOOT:
        return openbsd_directory_reboot_case(case, context)
    if operation == DRAGONFLY_REBOOT:
        return dragonfly_reboot_case(case, context)
    if operation == DRAGONFLY_COMBINED_REBOOT:
        return dragonfly_combined_reboot_case(case, context)
    if operation == DRAGONFLY_DIRECTORY_REBOOT:
        return dragonfly_directory_reboot_case(case, context)
    if operation == FREEBSD_DIRECTORY_REBOOT:
        return freebsd_directory_reboot_case(case, context)
    if operation == LINUX_DIRECTORY_REBOOT:
        return linux_directory_reboot_case(case, context)
    if operation == DRAGONFLY_GO_ABI:
        return run_dragonfly_abi(case, inputs, identity, context["roots"])
    if operation == DRAGONFLY_FAT32:
        return dragonfly_fat32_case(case, inputs, identity, state, context['lock'])
    if operation == DRAGONFLY_GO_REPLACEMENT:
        return dragonfly_go_replacement_case(case, inputs, identity, state, context['lock'])
    if operation == DRAGONFLY_LUKS1_PROFILE:
        return dragonfly_luks1_profile_case(case, inputs, identity, state, context["lock"])
    if operation == DRAGONFLY_LUKS1_PARTITION:
        return dragonfly_luks1_partition_case(case, inputs, identity, state, context['archive'], context['lock'],
                                              context.get('assigned_devices', ()))
    if operation == DRAGONFLY_PREFERENCES:
        return dragonfly_preferences_case(case, inputs, identity, state, context['lock'], context.get('archive'),
                                          assignments=context.get('assigned_devices', ()))
    if operation == DRAGONFLY_FOLDER_LIFECYCLE:
        return dragonfly_folder_lifecycle_case(case, inputs, identity, state, context['lock'], context['archive'])
    if operation == "gentoo-ufs1-device":
        return gentoo_ufs1_device(case, inputs, identity, state, context["archive"], context["lock"])
    if operation == LINUX_LUKS_DEVICE:
        return linux_luks_device(case, inputs, identity, state, context["archive"], context["lock"])
    if operation == FREEBSD_GELI_PROFILE:
        return freebsd_geli_profile_case(case, inputs, identity, state, context['lock'])
    if operation in {FREEBSD_PEFS, FREEBSD_CRYFS}:
        fixture = Path(context["archive"]) / "fixtures" / case.recipe["parameters"]["input"]["sha256"]
        return freebsd_backing_case(case, inputs, identity, state, fixture, context["lock"])
    if operation == FREEBSD_CRYPTOMATOR:
        fixture = Path(context["archive"]) / "fixtures" / case.recipe["parameters"]["input"]["sha256"]
        return freebsd_cryptomator_case(case, inputs, identity, state, fixture)
    if operation == FREEBSD_GUARDIAN_FILE:
        fixture = Path(context["archive"]) / "fixtures" / case.recipe["parameters"]["input"]["sha256"]
        return freebsd_guardian_file_case(case, inputs, identity, state, fixture, context["lock"])
    if operation == FREEBSD_GUARDIAN_DEVICE:
        fixture = Path(context["archive"]) / "fixtures" / case.recipe["parameters"]["input"]["sha256"]
        return freebsd_guardian_file_case(case, inputs, identity, state, fixture, context["lock"], context["assigned_devices"])
    if operation in {FREEBSD_GUARDIAN_STORAGE, GELI_PARTITION_OPERATION, VERACRYPT_PARTITION_OPERATION}:
        return freebsd_guardian_storage_case(case, inputs, identity, state, context['archive'], context['lock'],
                                              context.get('assigned_devices', ()))
    if operation == OPENBSD_CRYFS_AUTHORIZATION:
        return openbsd_cryfs_case(case, inputs, identity, state)
    if operation == OPENBSD_PREFERENCES:
        return openbsd_preferences_case(case, inputs, identity, state, context["lock"], context.get('archive'))
    if operation == OPENBSD_SOFTRAID_METADATA:
        return openbsd_softraid_metadata_case(case, inputs, identity, state, context["lock"])
    if operation in {OPENBSD_CRYPTO_DEVICE, OPENBSD_RAID1C_DEVICE}:
        return openbsd_crypto_disk_case(case, inputs, identity, state, context['archive'], context['lock'],
                                        context.get('assigned_devices', ()))
    if operation in {OPENBSD_RAID1C_METADATA, OPENBSD_RAID1C_REFUSAL}:
        return openbsd_raid1c_case(case, inputs, identity, state, context['lock'], context.get('archive'))
    if operation in {OPENBSD_READER_IMPORT, FREEBSD_READER_IMPORT}:
        return bsd_reader_case(case, inputs, identity, state, context["archive"], context["lock"])
    if operation == NETBSD_CRYFS_MAPPING:
        return netbsd_mapping_case(case, inputs, identity, state)
    if operation == NETBSD_PREFERENCES:
        return netbsd_preferences_case(case, inputs, identity, state, context["lock"], context.get('archive'))
    if operation == NETBSD_CGD_METADATA:
        return netbsd_cgd_metadata_case(case, inputs, identity, state, context["lock"])
    if operation == NETBSD_CGD_PARTITION:
        return netbsd_partition_case(case, inputs, identity, state, context['archive'], context['lock'],
                                     context['assigned_devices'])
    if operation == LINUX_FOLDER_RECOVERY:
        return linux_folder_recovery_case(case, inputs, identity, state)
    if operation == LINUX_PREFERENCES:
        return linux_preferences_case(case, inputs, identity, state, context['lock'])
    if operation == LINUX_DIRECTORY_LIFECYCLE:
        return linux_directory_lifecycle_case(case, inputs, identity, state, context['lock'], context['archive'])
    if operation == LINUX_DIRECTORY_REFUSAL:
        return linux_directory_refusal_case(case, inputs, identity, state, context['lock'])
    if operation == LINUX_DIRECTORY_WRONG_CREDENTIAL:
        return linux_directory_wrong_credential_case(case, inputs, identity, state, context['lock'])
    if operation == LINUX_DIRECTORY_DUPLICATE:
        return linux_directory_duplicate_case(case, inputs, identity, state, context['lock'])
    if operation == LINUX_DIRECTORY_BUSY:
        return linux_directory_busy_case(case, inputs, identity, state, context['lock'])
    if operation == LINUX_DIRECTORY_PROFILE:
        return linux_directory_profile_case(case, inputs, identity, state, context['lock'])
    if operation == USERSPACE_VERACRYPT_REFUSAL:
        return linux_userspace_veracrypt_case(case, inputs, identity, state)
    if operation == USERSPACE_VERACRYPT_FILE:
        return linux_userspace_file_case(case, inputs, identity, state, context.get('archive'))
    if operation == FREEBSD_PREFERENCES:
        return freebsd_preferences_case(case, inputs, identity, state, context['lock'], context.get('archive'))
    if operation in {"cli-storage", "helper-storage", "sqlite-profile", "linux-ufs1-file",
                     "debian-ufs2-helper", "fedora-ufs2-namespace", "linux-ufs2-namespace"}:
        if identity.host_id == 'freebsd':
            return freebsd_storage_smoke(case, inputs, identity, state, context["archive"], context["lock"])
        if identity.host_id == 'netbsd':
            return netbsd_storage_smoke(case, inputs, identity, state, context["archive"], context["lock"])
        if identity.host_id in {'openbsd', 'dragonflybsd'}:
            return installed_storage_smoke(case, inputs, identity, state, context['archive'], context['lock'])
        if identity.host_id == 'macos':
            return macos_storage_smoke(case, inputs, identity, state, context['archive'], context['lock'])
        return linux_storage_smoke(case, inputs, identity, state, context["archive"], context["lock"])
    if operation == "linux-create-policy":
        return linux_create_policy(case, inputs, identity, state)
    if operation == LINUX_CREATE_REFUSAL:
        return linux_destination_refusal(case, inputs, identity, state)
    if operation == 'linux-device-policy':
        return linux_device_policy(case,inputs,identity,state,context['lock'])
    if operation == "linux-keyslots":
        return linux_keyslots(case, inputs, identity, state)
    if operation == LINUX_KEYSLOT_PAYLOAD:
        return keyslot_payload(case, inputs, identity, state)
    if operation in {LINUX_LUKS_METADATA, VERACRYPT_OPERATION}:
        return linux_metadata(case, inputs, identity, state, context['lock'])
    if operation == STORAGE_OPTION_REFUSAL:
        return storage_option_refusal(case, inputs, identity, state, context['lock'])
    if operation == BSD_DESTINATION_REFUSAL:
        return bsd_destination_refusal(case, inputs, identity, state)
    if operation == "linux-cross-mode":
        return cross_mode(case, inputs, identity, state)
    if operation == "linux-tagged-mount":
        return tagged_mount(case, inputs, identity, state)
    if operation == 'helper-smoke':
        return helper_smoke(case, inputs, identity, state)
    if operation == 'credential-smoke':
        return credential_smoke(case, inputs, identity, state)
    if operation == "desktop-smoke":
        return desktop_smoke(case, inputs, identity, state)
    if operation == "macos-desktop-smoke":
        return macos_desktop_smoke(case, inputs, identity, state)
    if operation == MACOS_NATIVE_IMAGE:
        return macos_image_case(case, inputs, identity, state)
    if operation == MACOS_IMAGE_STORAGE:
        return macos_image_storage_case(case, inputs, identity, state, context['archive'], context['lock'])
    if operation == MACOS_EXT4_STORAGE:
        return macos_ext4_storage_case(case, inputs, identity, state, context['archive'], context['lock'])
    if operation == MACOS_VERACRYPT_STORAGE:
        return macos_veracrypt_storage_case(case, inputs, identity, state, context['archive'], context['lock'])
    if operation == MACOS_PARTITION_STORAGE:
        return macos_partition_storage_case(case, inputs, identity, state, context['archive'], context['lock'])
    if operation == MACOS_KEYFILE:
        return macos_keyfile_case(case, inputs, identity, state)
    if operation == MACOS_VERACRYPT_PROFILE:
        return macos_veracrypt_profile_case(case, inputs, identity, state)
    if operation == BSD_VERACRYPT_KEYFILE:
        return bsd_veracrypt_keyfile_case(case, inputs, identity, state, context['lock'])
    if operation == BSD_VERACRYPT_PROFILE:
        if case.recipe['parameters'].get('assigned_partition') is True:
            run_partition = openbsd_veracrypt_partition_case if identity.host_id == 'openbsd' else dragonfly_partition_case
            return run_partition(case, inputs, identity, state, context['archive'], context['lock'], context['assigned_devices'])
        if case.recipe['id'] in {'V01', 'Y01', 'Y02'}:
            return bsd_veracrypt_lifecycle_case(case, inputs, identity, state, context['archive'], context['lock'])
        return bsd_veracrypt_profile_case(case, inputs, identity, state, context['lock'])
    if operation == BSD_VERACRYPT_REFUSAL:
        return bsd_veracrypt_refusal_case(case, inputs, identity, state, context['lock'])
    if operation == MACOS_NATIVE_REOPEN:
        if case.recipe['parameters']['backend'] in MACOS_FUSE_REOPEN_BACKENDS:
            return macos_fuse_reopen_case(case, inputs, identity, state, context['archive'])
        return macos_reopen_case(case, inputs, identity, state, context['archive'])
    if operation == MACOS_NATIVE_GUARDIAN:
        return macos_guardian_case(case, inputs, identity, state)
    if operation == MACOS_UFS_RENAME:
        return macos_ufs_rename_case(case, inputs, identity, state)
    if operation == MACOS_DIRECTORY_BACKING:
        return macos_directory_case(case, inputs, identity, state, context['archive'])
    if operation == MACOS_DIRECTORY_STORAGE:
        return macos_directory_storage_case(case, inputs, identity, state, context['archive'], context['lock'])
    if operation == MACOS_PREFERENCES:
        return macos_preferences_case(case, inputs, identity, state)
    if operation == 'macos-device-policy':
        return macos_device_policy(case, inputs, identity, state, context['lock'])
    if operation == 'desktop-mismatch':
        return desktop_mismatch(case, inputs, identity, state, context['lock'])
    if operation == 'macos-desktop-mismatch':
        return macos_desktop_mismatch(case, inputs, identity, state, context['lock'])
    if operation == 'desktop-storage':
        adapter = macos_desktop_storage if identity.host_id == 'macos' else desktop_storage
        return adapter(case, inputs, identity, state, context['archive'], context['lock'])
    if operation == 'wayland-desktop':
        return run_wayland_desktop(case, inputs, identity, state, context['lock'])
    if operation == "release-build":
        from lurker_lab.build.macos_release import build_macos
        from lurker_lab.build.release import build_unix
        if identity.host_id == "macos":
            return build_macos(case, inputs, identity, Path(context["roots"]["cache_root"]) / "product-builds", state,
                               context["assets"], context["build_runtimes"])
        return build_unix(case, inputs, identity, Path(context["roots"]["cache_root"]) / "product-builds", state)
    if operation == "package-install":
        transaction = hashlib.sha256((case.plan_sha256 + "/" + case.planned["key"]).encode()).hexdigest()[:32]
        if identity.host_id == "macos":
            return install_macos(case, inputs, identity, state, transaction, context["lock"])
        if identity.host_id in {"freebsd", "dragonflybsd"}:
            return install_pkg(case, inputs, identity, state, transaction, context["lock"])
        if identity.host_id == "netbsd":
            return install_netbsd(case, inputs, identity, state, transaction, context["lock"])
        if identity.host_id == "openbsd":
            return install_openbsd(case, inputs, identity, state, transaction, context["lock"])
        if identity.host_id in {"fedora", "opensuse"}:
            return install_rpm(case, inputs, identity, state, context["assets"], transaction, context["lock"])
        if identity.host_id == "archlinux":
            return install_arch(case, inputs, identity, state, context["assets"], transaction, context["lock"])
        if identity.host_id == "gentoo":
            return install_gentoo(case, inputs, identity, state, context["assets"], transaction, context["lock"])
        return install_deb(case, inputs, identity, state, context["assets"], transaction, context["lock"])
    if operation == "package-cycle":
        if identity.host_id == "macos":
            return cycle_macos(case, inputs, identity, state)
        if identity.host_id in {"freebsd", "dragonflybsd"}:
            return cycle_pkg(case, inputs, identity, state)
        if identity.host_id == "netbsd":
            return cycle_netbsd(case, inputs, identity, state)
        if identity.host_id == "openbsd":
            return cycle_openbsd(case, inputs, identity, state)
        if identity.host_id in {"fedora", "opensuse"}:
            return cycle_rpm(case, inputs, identity, state)
        if identity.host_id == "archlinux":
            return cycle_arch(case, inputs, identity, state)
        if identity.host_id == "gentoo":
            return cycle_gentoo(case, inputs, identity, state)
        return cycle_deb(case, inputs, identity, state)
    if operation == "cli-smoke":
        if identity.host_id == "macos":
            return macos_cli_smoke(case, inputs, identity, state)
        if identity.host_id == "dragonflybsd":
            return dragonfly_cli_smoke(case, inputs, identity, state)
        if identity.host_id == "freebsd":
            return freebsd_cli_smoke(case, inputs, identity, state)
        if identity.host_id == "netbsd":
            return netbsd_cli_smoke(case, inputs, identity, state)
        if identity.host_id == "openbsd":
            return openbsd_cli_smoke(case, inputs, identity, state)
        return cli_smoke(case, inputs, identity, state)
    if operation in FILE:
        expected = case.recipe["parameters"]["input"]
        fixture = Path(context["archive"]) / "fixtures" / expected["sha256"]
        if operation == 'file-dependencies':
            return FILE[operation](case, inputs, identity, state, fixture, context['lock'])
        return FILE[operation](case, inputs, identity, state, fixture)
    raise ValueError("native case operation has no registered implementation")
