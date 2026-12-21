"""Identify missing package, frontend, file, regression and platform cases."""

from lurker_lab.common.inventory import HOST_IDS
from .catalog import LINUX, key_for
from .development_catalog import DISTRIBUTION_CASES
from lurker_lab.suites.bsd.bsd_veracrypt_lifecycle import dragonfly_veracrypt_lifecycle_recipe
from lurker_lab.suites.dragonfly.dragonfly_folder_lifecycle import FOLDER_VARIANTS, dragonfly_folder_lifecycle_recipe
from lurker_lab.suites.dragonfly.dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_BACKINGS
from lurker_lab.suites.dragonfly.dragonfly_preferences import dragonfly_go_backing_recipe
from lurker_lab.suites.freebsd.freebsd_guardian_file import BACKENDS as GUARDIAN_BACKENDS, FILE_SYSTEMS as GUARDIAN_FILESYSTEMS, guardian_case_key
from lurker_lab.suites.linux.linux_force_recipe import CREDENTIALS as FORCE_CREDENTIALS
from lurker_lab.suites.openbsd.openbsd_raid1c_recipe import SURVIVOR_SLOTS, openbsd_raid1c_survivor_recipe
from .qualification_scope import (DIRECTORY_ENGINES, bsd_macos_worker_loss_keys, credential_scope_keys, keyfile_regression_keys,
                                  linux_worker_loss_key, preferences_scope_keys)
from lurker_lab.suites.storage.storage_recipe import dragonfly_luks1_lifecycle_recipe, storage_smoke_key


PLATFORM_RANGES = {
    "freebsd": ("F", 6),
    "netbsd": ("N", 6),
    "openbsd": ("O", 5),
    "dragonflybsd": ("Y", 8),
    "macos": ("M", 6),
}


def required_fixed_keys(host):
    """Exact package, base frontend and file-encryption case keys."""
    keys = {key_for(host, f"B{i:02d}") for i in range(1, 7)}
    keys.update(key_for(host, identifier) for identifier in ("S01", "S02", "S08"))
    keys.update(storage_smoke_key(host, identifier) for identifier in ("S03", "S04"))
    keys.update(key_for(host, f"E{i:02d}") for i in range(1, 9))
    keys.update(key_for(host, identifier, backend=backend) for identifier in ("E09", "E10")
                for backend in ("age", "gnupg", "openssl"))
    keys.update(key_for(host, "E11", backend=backend) for backend in ("gnupg", "openssl"))
    return keys


def other_qualification_gaps(rows):
    """Report missing keys and missing numbered procedures in the candidate set."""
    admitted = {row["key"] for row in rows}
    procedures = {f'{row["host"]}/{row["id"]}' for row in rows}
    fixed = {key for host in HOST_IDS for key in required_fixed_keys(host)}
    lifecycle = {"owned-window-visible", "software-backend-selected", "normal-close-sent", "desktop-exit",
                 "desktop-run-passed", "installed-source-unchanged", "storage-unchanged"}
    full_windows = {row["host"] for row in rows if row["id"] == "S05" and lifecycle.issubset(row["assertions"])
                    and ("focused-window-confirmed" if row["host"] == "macos" else "owned-window-responsive") in row["assertions"]}
    frontend = {f"{host}/{identifier}" for host in HOST_IDS for identifier in ("S06", "S07")}
    regression = {f"{host}/R{i:02d}" for host in HOST_IDS for i in range(1, 9)
                  if i not in (2, 3, 7, 8) and (host != "macos" or i not in (4, 5))}
    preferences = {key for host in HOST_IDS for key in preferences_scope_keys(host)}
    credentials = {key for host in HOST_IDS for key in credential_scope_keys(host)}
    keyfiles = {key for host in HOST_IDS for key in keyfile_regression_keys(host)}
    worker_loss = {linux_worker_loss_key(host, backend) for host in LINUX for backend in DIRECTORY_ENGINES}
    native_worker_loss = {key for host in HOST_IDS if host not in LINUX for key in bsd_macos_worker_loss_keys(host)}
    configured_close = {f"{host}/R04/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default" for host in LINUX}
    configured_close.update({"freebsd/R04/geli/ufs2/container/file/mixed/cli/passphrase/aes/default",
                             "netbsd/R04/cgd/ufs2/container/file/mixed/cli/passphrase/aes/default",
                             "openbsd/R04/softraid/ufs2/container/file/mixed/cli/passphrase/aes/default",
                             "dragonflybsd/R04/luks1/ufs1/container/file/mixed/cli/passphrase/aes/default"})
    regression.difference_update("/".join(key.split("/")[:2]) for key in configured_close)
    platforms = {f"{host}/{DISTRIBUTION_CASES[host]}" for host in LINUX}
    platforms.update(f"{host}/L{i:02d}" for host in LINUX for i in range(1, 9) if i != 4)
    platforms.update(f"{host}/{prefix}{i:02d}" for host, (prefix, count) in PLATFORM_RANGES.items()
                     for i in range(1, count + 1))
    platforms.difference_update({"netbsd/N04", "freebsd/F02", "freebsd/F03", "freebsd/F04", "openbsd/O02", "dragonflybsd/Y01", "dragonflybsd/Y02", "dragonflybsd/Y04", "dragonflybsd/Y06"})
    guardian = {guardian_case_key(backend, filesystem, source) for backend in GUARDIAN_BACKENDS
                for filesystem in GUARDIAN_FILESYSTEMS for source in ("file", "device")}
    survivors = {openbsd_raid1c_survivor_recipe(route)['key'] for route in SURVIVOR_SLOTS}
    dragonfly_profiles = {recipe()['key'] for recipe in (dragonfly_luks1_lifecycle_recipe, dragonfly_veracrypt_lifecycle_recipe)}
    dragonfly_hammer2_file = dragonfly_veracrypt_lifecycle_recipe('Y02')['key']
    dragonfly_hammer2 = {dragonfly_hammer2_file, dragonfly_hammer2_file.replace('/inner/file/', '/inner/device/')}
    dragonfly_go_backings = {dragonfly_go_backing_recipe(filesystem)['key'] for filesystem in DRAGONFLY_PLAIN_BACKINGS}
    dragonfly_folder_routes = {dragonfly_folder_lifecycle_recipe(backend, variant)['key']
                               for backend in DIRECTORY_ENGINES for variant in FOLDER_VARIANTS}
    linux_ufs2 = {f"{host}/L05/luks/ufs2/inner/file/mixed/cli/passphrase/aes/default" for host in LINUX}
    linux_ufs2.update(f"{host}/L05/{backend}/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default"
                      for host in LINUX for backend in DIRECTORY_ENGINES)
    platforms.difference_update(f"{host}/L05" for host in LINUX)
    linux_force = {f"{host}/L03/luks/btrfs/inner/file/mixed/cli/{credential}/aes/default"
                   for host in LINUX for credential in FORCE_CREDENTIALS}
    platforms.difference_update(f"{host}/L03" for host in LINUX)
    gaps = []
    for label, missing in (
        ("B01–B06, S01–S04, S08 or E01–E11 recipes", fixed - admitted),
        ("full S05 procedures", {f"{host}/S05" for host in HOST_IDS if host not in full_windows}),
        ("S06–S07 procedures", frontend - procedures),
        ("R01–R08 procedures", regression - procedures),
        ("R02 default directory routes", preferences - admitted),
        ("R07 credential entry routes", credentials - admitted),
        ("R08 binary keyfile routes", keyfiles - admitted),
        ("Linux R03 worker-loss routes", worker_loss - admitted),
        ("BSD and macOS R03 worker-loss routes", native_worker_loss - admitted),
        ("R04 configured-close routes", configured_close - admitted),
        ("platform procedures", platforms - procedures),
        ("DragonFly Y01 file routes", dragonfly_profiles - admitted),
        ("DragonFly Y02 HAMMER2 routes", dragonfly_hammer2 - admitted),
        ("DragonFly Y04 gocryptfs backing routes", dragonfly_go_backings - admitted),
        ("DragonFly Y06 helper and process-loss routes", dragonfly_folder_routes - admitted),
        ("OpenBSD O02 survivor routes", survivors - admitted),
        ("Linux L03 force-create routes", linux_force - admitted),
        ("Linux L05 UFS2 routes", linux_ufs2 - admitted),
        ("FreeBSD F02 routes", guardian - admitted),
    ):
        if missing:
            gaps.append(f"{len(missing)} {label}, starting with {min(missing)}")
    return gaps
