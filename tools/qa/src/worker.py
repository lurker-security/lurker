"""Execute one frozen native host plan and publish predefined host reports."""

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback

from lurker_lab.common.layout import prepare_layout
from lurker_lab.common.inventory import HOST_IDS, Host
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.common.transport.jobs import start_worker
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import checkout_source, observe_checkout, private_directory
from lurker_lab.common.transport.ssh import IDENTITY_PROBE, Identity, parse_identity
from lurker_lab.common.version import tools_identity
from lurker_lab.common.transport.guest_reboot import confirm_locked_handoff, owner_record, same_machine
from lurker_lab.common.transport.local import LocalTransport
from .bundles import load_json, publish_manifest
from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
from lurker_lab.suites.packages.candidate_installation import RESTORERS, admit_candidate, installation_check
from lurker_lab.suites.packages.candidates import record_installed_package
from .cases import Case
from .linux.linux_state import linux_mount_type
from .executor import execute_child
from .resources import resource_conflict
from lurker_lab.suites.campaigns.power_campaign import power_key
from lurker_lab.common.packages import release_path, verify_package
from lurker_lab.suites.planning.qa_catalog import assigned_catalog
from lurker_lab.suites.planning.product_scope import require_product_scope
from lurker_lab.suites.planning.permissions import required_permissions
from lurker_lab.suites.packages.qa_install import install_assignment, restore_assignment
from lurker_lab.common.build_cleanup import retire_build_target
from lurker_lab.common.build_temporary import prepare_temporary, retire_temporary
from lurker_lab.suites.planning.capacity import case_capacity, checkout_capacity
from lurker_lab.suites.planning.capacity_settling import capacity_after_retirement
from lurker_lab.suites.planning.catalog import LINUX, qualification_catalog
from lurker_lab.suites.planning.development_catalog import CATALOG_SUITES, development_catalog
from lurker_lab.suites.dragonfly.dragonfly_fat32_case import OPERATION as DRAGONFLY_FAT32
from lurker_lab.suites.dragonfly.dragonfly_luks1_partition_case import OPERATION as DRAGONFLY_LUKS1_PARTITION
from lurker_lab.suites.dragonfly.dragonfly_luks1_recipe import OPERATION as DRAGONFLY_LUKS1_PROFILE
from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE
from lurker_lab.suites.freebsd.freebsd_cryptomator_case import OPERATION as FREEBSD_CRYPTOMATOR
from lurker_lab.suites.freebsd.freebsd_reboot_case import OPERATION as FREEBSD_REBOOT, RebootCasePending
from lurker_lab.suites.linux.linux_reboot_recipe import OPERATION as LINUX_REBOOT
from lurker_lab.suites.linux.linux_directory_reboot import OPERATION as LINUX_DIRECTORY_REBOOT
from .abort import stop_requested
from .frozen import verify_archive
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_FUSE_FILESYSTEMS
from lurker_lab.suites.freebsd.freebsd_guardian_file import OPERATION as FREEBSD_GUARDIAN_FILE
from lurker_lab.suites.freebsd.freebsd_guardian_file import DEVICE_OPERATION as FREEBSD_GUARDIAN_DEVICE
from lurker_lab.suites.freebsd.freebsd_guardian_storage import GELI_PARTITION_OPERATION, OPERATION as FREEBSD_GUARDIAN_STORAGE, VERACRYPT_PARTITION_OPERATION
from lurker_lab.common.recipes.linux_assets import ASSETS as LINUX_ASSETS
from lurker_lab.common.recipes.macos_inputs import ASSETS as MACOS_ASSETS
from lurker_lab.suites.macos.macos_backing import DRIVERS as MACOS_DIRECTORY_BACKING_DRIVERS
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.planning.execution_order import REBOOT_OPERATIONS, execution_order
from lurker_lab.suites.bsd.bsd_veracrypt_reboot import OPERATION as BSD_VERACRYPT_REBOOT
from lurker_lab.suites.netbsd.netbsd_directory_reboot import OPERATION as NETBSD_DIRECTORY_REBOOT
from .inputs_transfer import unpack_inputs
from lurker_lab.common.checks.physical_mac import hardware_problem
from .preflight import observe_inputs, worker_environment
from .planning.host_capabilities import INSTALLED_CAPABILITIES, native_capabilities
from lurker_lab.suites.dragonfly.dragonfly_modules import prepare_mapper
from lurker_lab.suites.reports.native_report import publish_host_report
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_REFUSE_FILESYSTEMS
from lurker_lab.suites.netbsd.netbsd_partition_case import OPERATION as NETBSD_CGD_PARTITION
from lurker_lab.suites.netbsd.netbsd_reboot_recipe import OPERATION as NETBSD_REBOOT
from lurker_lab.suites.openbsd.openbsd_directory_reboot import OPERATION as OPENBSD_DIRECTORY_REBOOT
from lurker_lab.suites.openbsd.openbsd_reboot_recipe import OPERATION as OPENBSD_REBOOT
from lurker_lab.suites.dragonfly.dragonfly_reboot_recipe import OPERATION as DRAGONFLY_REBOOT
from lurker_lab.suites.freebsd.freebsd_directory_reboot import OPERATION as FREEBSD_DIRECTORY_REBOOT
from lurker_lab.suites.openbsd.openbsd_crypto_disk_case import OPERATION as OPENBSD_CRYPTO_DEVICE
from lurker_lab.suites.openbsd.openbsd_softraid_recipe import OPERATION as OPENBSD_SOFTRAID_METADATA
from .operations import execute_case, supported_operations
from lurker_lab.suites.planning.experimental_filesystems import report_matrix
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES, filesystem_scope
from .receipts import host_record
from .round_reboot import reboot_stage_name
from .schema import PRODUCT_PRESENTATIONS, digest, fields, schema
from .snapshots import exit_code
from lurker_lab.common.recipes.native_inputs import NativeInputs


def required_capabilities(recipe):
    if recipe["operation"] == "cli-actions":
        return {"file.cms-shared"} if recipe["parameters"]["backend"] == "openssl" else set()
    if (recipe['operation'] == 'openbsd-preferences'
            and recipe['id'] == 'V09' and recipe['parameters']['backend'] == 'cryfs'):
        return {'file.cms-shared', 'setting.openbsd.memory-maps'}
    if recipe['operation'] in {'linux-userspace-veracrypt-refusal', 'linux-userspace-veracrypt-file'}:
        return {'host.linux-filesystem', 'fuse.device-access', 'kernel.module.fuse'}
    if recipe['operation'] == 'release-build':
        backends = recipe['parameters']['backends']
        required = {'build.prerequisites'}
        if recipe['host'] in {'fedora', 'gentoo'} and 'gocryptfs' in backends:
            required.add('sdk.go-runtime-license')
        if recipe['host'] == 'gentoo' and 'cryptomator' in backends:
            required.add('sdk.java-runtime-image')
        return required
    if recipe['operation'] in {'netbsd-cryfs-mapping', 'netbsd-preferences', NETBSD_DIRECTORY_REBOOT} or recipe.get('id') == 'N03':
        return {'host.netbsd-fuse'}
    if recipe['operation'] == NETBSD_CGD_PARTITION:
        return {'host.netbsd-fuse'} if recipe['parameters'].get('filesystem') in ('ntfs', *CGD_REFUSE_FILESYSTEMS) else set()
    if (recipe['operation'] == 'cli-storage' and recipe['host'] == 'netbsd'
            and recipe['parameters'].get('filesystem_option') in ('ntfs', *CGD_REFUSE_FILESYSTEMS)):
        return {'host.netbsd-fuse'}
    if recipe['operation'] == 'storage-option-refusal' and recipe['host'] == 'openbsd':
        return {'setting.openbsd.memory-maps'}
    if recipe['operation'] == 'storage-option-refusal' and recipe['host'] == 'macos':
        if recipe['id'] in {'V04', 'V05', 'V06'}:
            backend = recipe['parameters']['backend']
            if backend in DIRECTORY_ENGINES:
                return {'macos.fuse-t-installation'}
            if backend == 'veracrypt':
                return {'macos.macfuse-installation'}
        return set()
    if recipe['operation'] in {'openbsd-preferences', OPENBSD_DIRECTORY_REBOOT, OPENBSD_SOFTRAID_METADATA}:
        return {'setting.openbsd.memory-maps'}
    if recipe['operation'] == 'freebsd-pefs-ufs2':
        return set()
    if recipe["operation"] == "firefox" and recipe["host"] in LINUX:
        return {"fuse.device-access"}
    if recipe['operation'] in {FREEBSD_CRYPTOMATOR, 'linux-folder-recovery', 'full-storage', 'io-error'}:
        return {'fuse.device-access'}
    if recipe['operation'] in {FREEBSD_GUARDIAN_FILE, FREEBSD_GUARDIAN_DEVICE, FREEBSD_GUARDIAN_STORAGE}:
        return {'host.freebsd-guardian', 'fuse.device-access'}
    if recipe['operation'] == GELI_PARTITION_OPERATION:
        return {'fuse.device-access'} if recipe['parameters']['filesystem'] in FREEBSD_FUSE_FILESYSTEMS else set()
    if recipe['operation'] == VERACRYPT_PARTITION_OPERATION:
        return {'fuse.device-access'}
    if recipe['operation'] == 'macos-preferences':
        if recipe['id'] == 'V09' and recipe['parameters']['backend'] != 'cryfs':
            return set()
        return {'macos.fuse-t-installation'}
    if recipe['operation'] == 'macos-veracrypt-keyfile':
        return {'macos.macfuse-installation'}
    if recipe['operation'] in {'macos-veracrypt-profile', 'macos-veracrypt-storage',
                               'macos-native-guardian', 'macos-ufs2-rename'}:
        return {'macos.macfuse-installation'}
    if recipe['operation'] == 'macos-partition-storage':
        return {'macos.macfuse-installation'} if recipe['parameters']['backend'] == 'veracrypt' else set()
    if recipe['operation'] == 'macos-ext4-storage':
        needed = {'macos.fuse-t-installation'}
        if recipe['parameters']['backend'] == 'veracrypt':
            needed.add('macos.macfuse-installation')
        return needed
    if recipe['operation'] == 'macos-directory-storage':
        needed = {'macos.fuse-t-installation'}
        if recipe['parameters']['filesystem'] in MACOS_DIRECTORY_BACKING_DRIVERS:
            needed.add('macos.macfuse-installation')
        return needed
    if recipe['operation'] in {'bsd-veracrypt-keyfile', 'bsd-veracrypt-refusal', 'bsd-veracrypt-profile', BSD_VERACRYPT_REBOOT}:
        if recipe['host'] == 'dragonflybsd' and recipe['parameters'].get('filesystem_option') in DRAGONFLY_ENCRYPTED_FUSE:
            return {'setting.dragonfly.device-mapper', 'fuse.device-access', 'setting.dragonfly.stock-fuse'}
        return {'freebsd': {'fuse.device-access'}, 'openbsd': {'setting.openbsd.memory-maps'},
                'dragonflybsd': {'setting.dragonfly.device-mapper'}}[recipe['host']]
    if recipe['operation'] == DRAGONFLY_LUKS1_PARTITION and recipe['parameters']['filesystem'] in DRAGONFLY_ENCRYPTED_FUSE:
        return {'setting.dragonfly.device-mapper', 'fuse.device-access', 'setting.dragonfly.stock-fuse'}
    if recipe['operation'] in {DRAGONFLY_FAT32, DRAGONFLY_LUKS1_PROFILE, DRAGONFLY_LUKS1_PARTITION, DRAGONFLY_REBOOT}:
        return {'setting.dragonfly.device-mapper'}
    if recipe['operation'] in {'linux-preferences', 'linux-directory-refusal', 'linux-directory-wrong-credential',
                               'linux-directory-duplicate', 'linux-directory-busy-close', 'linux-directory-create-profile',
                               LINUX_DIRECTORY_REBOOT}:
        return {'fuse.device-access', 'kernel.module.btrfs'}
    if recipe['operation'] == 'linux-directory-lifecycle':
        filesystem = recipe['parameters'].get('filesystem', 'btrfs')
        if filesystem == 'ufs2':
            return {'fuse.device-access', 'host.linux-ufs2'}
        if filesystem == 'ufs1':
            return {'fuse.device-access', 'kernel.module.ufs'}
        # The native NTFS probe chooses a kernel writer or the distribution's NTFS-3G.
        return {'fuse.device-access'} if filesystem == 'ntfs' else {'fuse.device-access', 'kernel.module.' + filesystem}
    if recipe['operation'] in {'freebsd-preferences', FREEBSD_DIRECTORY_REBOOT}:
        return set() if recipe['parameters']['backend'] == 'pefs' else {'fuse.device-access'}
    if recipe.get('id') == 'D05':
        return {'kernel.module.dm_crypt', 'kernel.module.fuse', 'kernel.module.ufs', 'host.linux-ufs2'}
    if recipe['operation'] == 'linux-luks-device':
        filesystem = recipe['parameters']['profile']['filesystem']
        if filesystem == 'ufs2':
            return {'kernel.module.dm_crypt', 'kernel.module.fuse', 'host.linux-ufs2'}
        driver = {'ufs1': 'ufs'}.get(filesystem, filesystem)
        return {'kernel.module.dm_crypt'} if driver == 'ntfs' else {'kernel.module.dm_crypt', 'kernel.module.' + driver}
    if recipe.get('id') == 'V01' and recipe['host'] in LINUX:
        filesystem = recipe['parameters']['filesystem_option']
        if filesystem in ('ext4', 'xfs', 'exfat', 'fat32', 'hammer2', 'zfs', 'apfs'):
            return {'kernel.module.dm_crypt', 'kernel.module.' + linux_mount_type(filesystem)}
    if recipe['operation'] == 'linux-veracrypt-metadata' and recipe['privilege'] == 'login-user':
        return {'fuse.device-access', 'kernel.module.fuse'}
    if (recipe['operation'] in {'linux-luks-metadata', 'linux-veracrypt-metadata'}
            or recipe['operation'] == 'storage-option-refusal' and recipe['host'] in LINUX
            or recipe.get('id') in {'L03', 'R04', 'R06', 'R08', 'V01', 'V04', 'V05', 'V06'} and recipe.get('host') in LINUX
            and recipe['parameters']['profile']['native_filesystem'] == 'btrfs'):
        return {'kernel.module.dm_crypt', 'kernel.module.btrfs'}
    if recipe['operation'] == 'linux-ufs1-file':
        return {'kernel.module.dm_crypt', 'kernel.module.ufs'}
    if recipe['operation'] in {'debian-ufs2-helper', 'fedora-ufs2-namespace', 'linux-ufs2-namespace'}:
        return {'kernel.module.dm_crypt', 'kernel.module.fuse', 'host.linux-ufs2'}
    if recipe['operation'] in {'cli-storage','helper-storage','desktop-storage','sqlite-profile'}:
        if recipe['host'] == 'openbsd':
            return {'setting.openbsd.memory-maps'}
        if recipe['host'] == 'freebsd' and recipe['parameters'].get('filesystem_option') in FREEBSD_FUSE_FILESYSTEMS:
            return {'fuse.device-access'}
        if recipe['host'] == 'dragonflybsd' and recipe['parameters'].get('filesystem_option') in DRAGONFLY_ENCRYPTED_FUSE:
            return {'fuse.device-access', 'setting.dragonfly.stock-fuse', 'setting.dragonfly.device-mapper'}
        return set() if recipe['host'] in {'freebsd', 'netbsd', 'dragonflybsd', 'macos'} else {'kernel.module.dm_crypt'}
    if recipe['operation'] == 'linux-create-policy':
        return {'host.linux-filesystem'}
    if recipe['operation'] == 'linux-create-refusal' and recipe['privilege'] == 'login-user':
        return {'host.linux-filesystem'}
    if recipe['operation'] == 'linux-cross-mode':
        return {'host.linux-filesystem', 'fuse.device-access', 'kernel.module.fuse', 'kernel.module.dm_crypt'}
    if recipe['operation'] in {'linux-tagged-mount', 'linux-keyslot-payload'}:
        return {'kernel.module.dm_crypt'}
    if recipe['operation'] == 'file-dependencies':
        return set()
    if recipe['operation'] in {'file-output', 'file-truncated'}:
        return {'age': set(), 'gnupg': {'file.gnupg-passphrase'},
                'openssl': {'file.cms-shared'}}[recipe['parameters']['backend']]
    return {'age-recipients': {'file.age-pq'}, 'gpg-passphrase': {'file.gnupg-passphrase'},
            'gpg-recipients': set(), 'gpg-mixed': {'file.gnupg-passphrase'},
            'cms-shared': {'file.cms-shared'},
            'cms-recipients': {'file.cms-shared'},
            'cms-mixed': {'file.cms-shared'}}.get(recipe['operation'], set())


def native_identity(host):
    return parse_identity(host, subprocess.check_output(["/bin/sh", "-c", IDENTITY_PROBE]))


def required_tools(recipe):
    if recipe["operation"] == "cli-actions":
        tool = {"gnupg": "gpg", "openssl": "openssl"}.get(recipe["parameters"]["backend"])
        return {"python", tool} if tool else {"python"}
    operation = recipe["operation"]
    if operation in {FREEBSD_REBOOT, NETBSD_REBOOT, NETBSD_DIRECTORY_REBOOT, OPENBSD_REBOOT, OPENBSD_DIRECTORY_REBOOT,
                     DRAGONFLY_REBOOT, FREEBSD_DIRECTORY_REBOOT, BSD_VERACRYPT_REBOOT}:
        return {"python", "cc"}
    if operation in {LINUX_REBOOT, LINUX_DIRECTORY_REBOOT}:
        return {"python"}
    if operation == 'file-dependencies':
        return {'python', 'gpg' if recipe['parameters']['retained_backend'] == 'gnupg' else 'openssl'}
    if operation == "workspace-tests" and recipe["host"] == "dragonflybsd":
        return {"git", "cargo", "rustc", "cc"}
    if operation in {"workspace-check", "workspace-tests"}:
        return {"git", "cargo", "rustc"}
    if operation == "script-tests":
        return {"git", "python", "cc", "make"} if recipe['host'] == 'openbsd' else {"git", "python", "cc"}
    if operation == 'macos-native-reopen' and recipe['parameters']['backend'] in {'veracrypt', 'gocryptfs', 'cryfs', 'cryptomator'}:
        return {'python', 'cc'}
    if operation == 'macos-image-storage':
        return {'python', 'cc'} if recipe['parameters']['filesystem'] in {'exfat', 'fat32', 'ntfs', 'zfs'} else {'python'}
    if operation == 'macos-veracrypt-keyfile':
        return {'python'}
    if operation == 'storage-option-refusal' and recipe['host'] == 'macos':
        return {'python', 'cc'} if recipe['parameters'].get('backend') in DIRECTORY_ENGINES else {'python'}
    if operation in {'macos-veracrypt-profile', 'macos-native-guardian', 'macos-ufs2-rename', 'macos-device-policy'}:
        return {'python'}
    if operation == OPENBSD_CRYPTO_DEVICE:
        return {'python', 'cc'}
    if (operation in {FREEBSD_GUARDIAN_STORAGE, GELI_PARTITION_OPERATION, VERACRYPT_PARTITION_OPERATION}
            or operation == 'bsd-veracrypt-profile' and recipe['id'] != 'V09'):
        return {'python', 'cc'}
    if operation in {'bsd-veracrypt-keyfile', 'bsd-veracrypt-refusal', 'bsd-veracrypt-profile', 'bsd-file-destination-refusal',
                     'linux-userspace-veracrypt-refusal',
                     'linux-userspace-veracrypt-file'}:
        return {'python'}
    if operation == 'storage-option-refusal' and recipe['host'] in {'openbsd', 'dragonflybsd'}:
        return {'python', 'cc'}
    if operation in {'cli-storage', 'helper-storage', 'desktop-storage', 'sqlite-profile', 'macos-desktop-mismatch'} and recipe['host'] == 'macos':
        return {'python'}
    if operation in {"desktop-smoke", "desktop-controls", "desktop-mismatch", "desktop-storage", "cli-storage", "helper-storage", "macos-directory-backing",
                     "macos-directory-storage", "macos-veracrypt-storage", "macos-ext4-storage", "macos-partition-storage",
                     "macos-preferences",
                     "sqlite-profile", "freebsd-preferences", "linux-ufs1-file", "debian-ufs2-helper", "fedora-ufs2-namespace",
                     "linux-ufs2-namespace", "netbsd-cryfs-mapping", "netbsd-preferences", "netbsd-cgd-partition", "openbsd-preferences",
                     DRAGONFLY_LUKS1_PROFILE,
                     DRAGONFLY_LUKS1_PARTITION, OPENBSD_SOFTRAID_METADATA}:
        return {"python", "cc"}
    if operation in {'file-output', 'file-truncated'}:
        return {'age': {'python'}, 'gnupg': {'python', 'gpg'},
                'openssl': {'python', 'openssl'}}[recipe['parameters']['backend']]
    if operation == "age-recipients":
        return {"python", "age", "age-keygen"}
    if operation in {"gpg-passphrase", "gpg-recipients", "gpg-mixed"}:
        return {"python", "gpg"}
    if operation in {"cms-shared", "cms-recipients", "cms-mixed"}:
        return {"python", "openssl"}
    if operation == "release-build":
        tools = {"git", "python", "cargo", "rustc", "cc", "c++", "cmake", "make", "patch"}
        backends = recipe["parameters"]["backends"]
        if "gocryptfs" in backends:
            tools.add("go")
        if "cryptomator" in backends:
            tools.update({"java", "maven"})
            if recipe["host"] == "dragonflybsd":
                tools.add("jextract")
        if recipe["host"] == "macos" or (recipe["host"] == "openbsd" and "cryfs" in backends):
            tools.update({"uv", "pkg-config"})
        return tools
    return {"python"}


def prepare_workspace(host, profile, identity, roots, facts, job, checkout, source, lockfile_sha256,
                      owner, python, recipes):
    if facts.exists() or facts.is_symlink():
        raise ValueError("native host facts already exist; observe the original worker instead of restarting")
    private_directory(facts)
    private_directory(facts / "evidence")
    recipes = [r for r in recipes if "not_applicable" not in r.get("parameters", {})]
    tools = set().union(*(required_tools(recipe) for recipe in recipes))
    required = set().union(*(required_capabilities(recipe) for recipe in recipes))
    # Private providers are available only after the candidate is installed.
    required.difference_update(INSTALLED_CAPABILITIES)
    building = any(recipe["operation"] == "release-build" for recipe in recipes)
    observed = observe_inputs(host, profile, identity, roots, owner, job, python, tools, required, building)
    if profile is not None:
        capacity = checkout_capacity(roots)
        atomic_json(facts / "evidence/checkout-capacity.json", capacity)
        if not capacity["ready"]:
            observed["ready"] = False
            observed["issues"].append({"id": "source.capacity", "problem": "insufficient or unverified checkout space",
                                       "evidence": "evidence/checkout-capacity.json"})
        missing = [name for name in ("git", "python") if not observed["tool_ready"].get(name)]
        if missing:
            observed["ready"] = False
            observed["issues"].append({"id": "source.tools", "problem": "source checkout tools are unavailable", "missing": missing})
    temporary = None
    if observed["ready"]:
        try:
            temporary = prepare_temporary(roots.get("temp_root"))
            atomic_json(job / "temporary.json", temporary)
        except (OSError, ValueError):
            observed["ready"] = False
            observed["issues"].append({"id": "source.temporary", "problem": "short private native temporary storage is unavailable"})
    try:
        observed["environment"] = worker_environment(observed["environment"], temporary, job, build=profile is not None)
    except ValueError as error:
        observed.update(ready=False, environment={})
        observed["issues"].append({"id": "worker.environment", "problem": str(error)})
    atomic_json(facts / "evidence/build-temporary.json", {"schema": 1, "temporary": temporary})
    atomic_json(facts / "evidence/preflight.json", observed)
    if observed["ready"] and profile is not None:
        private_directory(checkout.parent)
        checkout_source(job / "inputs/source.bundle", checkout, source, git_path=observed["selected"]["git"])
        if sha256_file(checkout / "lurker/Cargo.lock") != lockfile_sha256:
            raise ValueError("native source lockfile differs from the predefined build input")
    return observed, temporary


def checkpoint_outcomes(rows, checkpoint):
    """Recover execution order after JSON sorted the keys of the outcome map."""
    saved = checkpoint["outcomes"]
    keys = [row["key"] for row in rows[:len(saved)]]
    if keys != checkpoint["completed_keys"] or set(keys) != set(saved):
        raise ValueError("the native reboot checkpoint skipped or reordered cases")
    if len(rows) <= len(saved) or rows[len(saved)]["key"] != checkpoint["case_key"]:
        raise ValueError("the next case differs from the original reboot checkpoint")
    return {key: saved[key] for key in keys}


def execute(request, job, *, resume=None, archive_inputs=None):
    fields(request, "schema round host identity token plan_sha256 archive archive_sha256 tools_path tools_sha256 python")
    schema(request["schema"])
    digest(request["plan_sha256"])
    host = Host(**request["host"])
    identity = native_identity(host)
    job = Path(job)
    before = Identity(**request["identity"])
    transport = LocalTransport()
    problem = hardware_problem(transport, host, before)
    if problem:
        raise ValueError(problem)
    lock = HostLock(transport, before, request["token"], request["round"])
    checkpoint = None
    boot_ids = [before.boot]
    if resume is None:
        if identity != before:
            raise ValueError("native host identity changed after qualification dispatch")
        owner = lock.acquire()
        started = utc_text(utc_now())
        frozen = unpack_inputs(request["archive"], request["archive_sha256"], job / "inputs")
    else:
        record = job / (reboot_stage_name(resume["case_key"]) + ".json")
        if sha256_file(record) != resume["checkpoint_sha256"]:
            raise ValueError("native reboot checkpoint changed")
        checkpoint = read_json(record)
        if (checkpoint["plan_sha256"] != request["plan_sha256"] or checkpoint["token"] != request["token"]
                or checkpoint["case_key"] != resume["case_key"]):
            raise ValueError("native reboot checkpoint belongs to a different round")
        owner = owner_record(before, request["token"], request["round"])
        phase_before = Identity(**checkpoint["before"])
        boot_ids = checkpoint["boot_ids"]
        if (not boot_ids or boot_ids[0] != before.boot or boot_ids[-1] != phase_before.boot
                or len(set(boot_ids)) != len(boot_ids) or not same_machine(before, phase_before)
                or phase_before.release != before.release):
            raise ValueError("native reboot checkpoint has a different host or boot history")
        started = checkpoint["started"]
        if "boot" in resume["result"]:
            if resume["result"]["boot"]["after"] != identity.record() or identity.boot in boot_ids:
                raise ValueError("native reboot result differs from the resumed boot")
            if power_key(host.id, checkpoint["case_key"]):
                from lurker_lab.suites.campaigns.power_event import verify_cut
                if (host.allow_hardware_stress_tests is not True or not request["round"].startswith("campaign-")
                        or not same_machine(before, identity) or identity.release != before.release
                        or lock.inspect() != owner):
                    raise ValueError("power-loss continuation lost its original target")
                if resume["result"]["status"] != "BLOCKED":
                    verify_cut(checkpoint, resume["result"]["event"], phase_before, identity)
            else:
                confirm_locked_handoff(transport, host, phase_before, lock, owner, identity)
            boot_ids.append(identity.boot)
        elif identity != phase_before or lock.inspect() != owner:
            raise ValueError("the failed reboot case has uncertain native ownership")
        frozen = verify_archive(job / "inputs")
    plan, plan_sha = frozen["plan"], frozen["plan_sha256"]
    if plan["round"] != request["round"] or plan_sha != request["plan_sha256"] or host.id not in plan["hosts"]:
        raise ValueError("native worker received a different frozen round")
    if (sha256_file(request["tools_path"]) != request["tools_sha256"]
            or hashlib.sha256(frozen["files"]["tools.zip"]).hexdigest() != request["tools_sha256"]
            or tools_identity()["commit"] != plan["suite_commit"]):
        raise ValueError("native worker code differs from the frozen suite revision")
    inventory = load_json(frozen["files"]["inventory.json"])
    if json_bytes(inventory["hosts"][host.id]) != json_bytes(request["host"]):
        raise ValueError("native host assignment differs from the frozen inventory")
    qa = plan["schema"] == 3
    # Only the offline archive controls provide source operations.
    profile = None
    if not qa:
        if archive_inputs is None:
            raise ValueError("source rounds are historical evidence only. Supply a package QA plan")
        profile = archive_inputs.profile(host.id)
        if load_json(frozen["files"]["profiles.json"])["hosts"][host.id] != profile:
            raise ValueError("native host profile differs from the frozen plan")
    if (host.tools.get("python", request["python"]) != request["python"]
            or not Path(request["python"]).is_absolute()
            or Path(request["python"]).resolve() != Path(sys.executable).resolve()):
        raise ValueError("native Python differs from the selected test interpreter")
    # Case probes also run after installation and after a reboot.
    host = replace(host, tools=host.tools | {"python": request["python"]})
    kind = frozen["catalog"]["kind"]
    candidate = (load_json(frozen["files"]["candidate-inputs.json"])
                 if "candidate-inputs.json" in frozen["files"] else None)
    if (kind == "candidate") != (candidate is not None):
        raise ValueError("candidate catalog differs from the frozen candidate selection")
    if not qa and kind not in {"qualification", "candidate"} and kind not in CATALOG_SUITES:
        raise ValueError("unsupported native case catalog")
    if qa:
        for recipe in frozen["catalog"]["recipes"].values():
            require_product_scope(recipe, dispatch=True)
        selection = inventory.get("selection")
        if sorted(inventory["hosts"]) != plan["hosts"]:
            raise ValueError("package QA assignments differ from the plan")
        if frozen["presentation"]["kind"] == "qualification":
            if plan["hosts"] != sorted(HOST_IDS) or selection not in (None, {"suites": ["cli"]}):
                raise ValueError("package QA requires all eleven targets and a complete suite")
            selection = selection or {}
        elif frozen["presentation"]["kind"] == "campaign":
            if (set(selection) != {"campaign", "disposable"} or selection["disposable"] is not True
                    or not plan["round"].startswith("campaign-")):
                raise ValueError("campaign requires a disposable host assignment")
        elif (frozen["presentation"]["kind"] != "pilot" or set(selection) != {"suites", "cases"}
              or any(not isinstance(items, list) for items in selection.values())):
            raise ValueError("invalid package QA pilot selection")
        rules = inventory.get("exclusions", inventory.get("gnupg_add_recipients"))
        expected_catalog, expected_rows = assigned_catalog(inventory["hosts"], selection, rules)
        lockfile_sha256 = None
        scope = report_matrix if frozen["presentation"]["schema"] in PRODUCT_PRESENTATIONS else filesystem_scope
        if frozen["presentation"]["matrix"] != {name: scope(name) for name in plan["hosts"]}:
            raise ValueError("QA filesystem scope differs from the fixed catalog")
    else:
        lockfiles = {recipe["parameters"]["lockfile_sha256"] for recipe in frozen["catalog"]["recipes"].values()
                     if "lockfile_sha256" in recipe["parameters"]}
        if candidate is not None:
            lockfile_sha256 = candidate["lockfile_sha256"]
        elif len(lockfiles) == 1:
            lockfile_sha256 = lockfiles.pop()
        else:
            raise ValueError("native catalog requires one frozen product lockfile")
        if kind == "qualification":
            if plan["hosts"] != sorted(HOST_IDS) or set(inventory["hosts"]) != set(HOST_IDS):
                raise ValueError("native qualification requires the complete eleven-host assignment")
            usb = any(device["kind"] == "physical-sample" for device in inventory["hosts"]["macos"]["devices"])
            reboot_hosts = {name for name, entry in inventory['hosts'].items() if entry['allow_reboot']}
            expected_catalog, expected_rows = qualification_catalog(lockfile_sha256, mac_usb_assigned=usb, reboot_hosts=reboot_hosts)
            matrix = {name: filesystem_scope(name, mac_usb_assigned=usb and name == "macos") for name in plan["hosts"]}
            if frozen["presentation"]["kind"] != "qualification" or frozen["presentation"]["matrix"] != matrix:
                raise ValueError("native qualification filesystem scope differs from the fixed profile")
        elif candidate is not None:
            expected_catalog, expected_rows = candidate_catalog(
                plan["hosts"], lockfile_sha256, {name: supported_operations(name) for name in HOST_IDS},
                suites=candidate["suites"], cases=candidate["cases"],
                reboot_hosts={name for name, entry in inventory["hosts"].items() if entry["allow_reboot"]})
        else:
            expected_catalog, expected_rows = development_catalog(
                plan["hosts"], lockfile_sha256,
                {name: supported_operations(name) for name in plan["hosts"]},
                suite=CATALOG_SUITES[kind])
    if expected_catalog != frozen["catalog"] or expected_rows != plan["plan"]:
        raise ValueError("native executable recipes differ from the suite's predefined catalog")
    rows = execution_order([row for row in plan["plan"] if row["host"] == host.id], frozen["catalog"]["recipes"])
    planned_count = len(rows)
    roots = host.resolved_roots(identity.home)
    prepare_layout(roots, "temp_root", "cache_root")
    facts = Path(roots["result_root"]) / plan["round"] / host.id / "facts"
    if qa:
        assignment = load_json(frozen["files"]["packages.json"])[host.id]
        package_dir = None
        if "problem" not in assignment:
            try:
                package_dir = release_path(roots["package_root"], inventory["origins"][host.id])
                verify_package(package_dir, host.id, assignment)
            except (OSError, ValueError) as error:
                if checkpoint is not None:
                    raise
                assignment = {"problem": str(error)}
        source = {"commit": assignment.get("product_commit")}
        checkout = private_directory(job / "runtime")
    else:
        source = load_json(frozen["files"]["source.json"])
        checkout = Path(roots["source_root"]) / plan["round"]
    if checkpoint is None:
        recipes = [frozen["catalog"]["recipes"][row["recipe_sha256"]] for row in rows]
        observed, temporary = prepare_workspace(host, profile, identity, roots, facts, job, checkout,
                                                source, lockfile_sha256, owner, request["python"], recipes)
    else:
        observed = read_json(facts / "evidence/preflight.json")
        temporary = read_json(job / "temporary.json")
        observed["environment"] = worker_environment(observed["environment"], temporary, job, build=not qa)
        if qa:
            source["commit"] = checkpoint["state"].get("product_commit")
        else:
            check = observe_checkout(checkout, requested_commit=source["commit"], git_path=observed["selected"]["git"])
            if check["commit"] != source["commit"] or check["tree"] != source["tree"] or check["dirty"]:
                raise ValueError("native reboot checkout changed")
    environment = observed["environment"]
    inputs_type = NativeInputs if qa else archive_inputs
    inputs = inputs_type(checkout, source, observed["selected"], environment, host.build_jobs,
                         Path(request["tools_path"]), request["tools_sha256"],
                         native_providers={item['id']: item.get('observed', {}) for item in observed.get('capabilities', [])
                                           if item['id'] in {'file.cms-shared', 'host.linux-ufs2', 'kernel.module.ufs'} and item['status'] == 'ready'})
    if qa:
        artifacts = [] if "problem" in assignment else [
            {"name": "assigned-package", "kind": "package", "sha256": assignment["sha256"], "bytes": assignment["bytes"]}]
        state = {"artifacts": artifacts, "retained": [], "resources": [], "pending_cleanup": []}
        assets, selected_assets = {}, ()
    else:
        state = {"artifacts": [{"name": "product-source", "kind": "source", "sha256": source["sha256"], "bytes": source["bytes"]}],
                 "retained": [], "resources": [], "pending_cleanup": []}
        assets = load_json(frozen["files"]["source-assets.json"])
        if assets["commit"] != source["commit"]:
            raise ValueError("native integration assets differ from the selected product")
        selected_assets = MACOS_ASSETS if host.id == "macos" else LINUX_ASSETS
    case_root = job
    if qa and host.id == "macos":
        from .macos.macos_guard import case_directory
        case_root = case_directory(job)
    context = {"inputs": inputs, "identity": identity, "test_in_home": host.test_in_home, "state": state, "roots": roots, "lock": owner,
               "confirmed_boot_history": tuple(boot_ids),
               "assigned_devices": (), "allow_reboot": host.allow_reboot,
               "allow_hardware_stress_tests": host.allow_hardware_stress_tests,
               "assets": {name: assets["files"][name] for name in selected_assets},
               "archive": str(case_root / "inputs"), "build_runtimes": observed.get("build_runtimes", {})}
    if qa:
        context.update(assignment=assignment, packages=package_dir, openbsd_relink=inventory.get("openbsd_relink"))
    admission, restoration = None, None
    outcomes = {}
    if checkpoint is not None:
        state.update(checkpoint["state"])
        outcomes = checkpoint_outcomes(rows, checkpoint)
        rows = rows[len(outcomes):]
        if checkpoint["restoration"] is not None:
            restoration = (installation_check(plan, plan_sha, facts, job, host.id, state["candidate"]["version"],
                                              checkpoint=checkpoint["restoration"]), RESTORERS[host.id])
    elif candidate is not None:
        admission, restoration = admit_candidate(
            candidate["hosts"][host.id], plan, plan_sha, facts, job, context, observed,
            lambda recipe: case_capacity(roots, job, environment, host.id, recipe))
        atomic_json(facts / "evidence/candidate-admission.json", admission)
    progress_root = job if resume is None else job / reboot_stage_name(resume["case_key"])

    def progress(current):
        atomic_json(progress_root / "progress.json", {
            "schema": 1, "round": plan["round"], "host": host.id, "updated": utc_text(utc_now()),
            "completed": len(outcomes), "planned": planned_count, "current_key": current,
            "last_key": next(reversed(outcomes), None)})

    def dispatch(current, arguments):
        if not qa:
            return execute_case(current, arguments)

        def actions(child):
            return execute_case(child, arguments)

        return execute_child(current, actions, context=arguments)

    isolated = {}
    # Package installation precedes the first dependent case on each boot.
    capabilities = {item["id"]: item["status"] for item in observed.get("capabilities", ())}
    stopped = False
    for row in rows:
        recipe = frozen["catalog"]["recipes"][row["recipe_sha256"]]
        if qa and not stopped:
            stopped = stop_requested(job, request)
        artifact = source["sha256"] if recipe["artifact_kind"] == "source" else None
        if qa and recipe["artifact_kind"] == "package":
            artifact = assignment.get("sha256")
        continuing = checkpoint is not None and row["key"] == checkpoint["case_key"]
        restoring = recipe["operation"] == "restore-product" and "candidate" in state
        case = Case(plan, row, recipe, plan_sha, facts, case_root / "cases", artifact,
                    checkpoint=checkpoint["case"] if continuing else None,
                    aborted=stopped and not continuing and not restoring)

        def run(current):
            for flag in required_permissions(recipe):
                if getattr(host, flag) is not True:
                    current.block("setup", {"capability": flag})
            if continuing:
                if qa and selection.get("campaign") == "power-loss":
                    from lurker_lab.suites.campaigns.power_worker import run_power
                    if "boot" not in resume["result"] and resume["result"]["status"] != "BLOCKED":
                        raise ValueError("power-loss continuation lacks a new boot")
                    return run_power(current, context, checkpoint=checkpoint, result=resume["result"])
                dispatch(current, context | {"reboot_result": resume["result"],
                                             "reboot_checkpoint": checkpoint["request"]})
                return
            if qa and "problem" in assignment:
                current.block("setup", {"capability": "assigned-package", **assignment})
            if admission is not None:
                if admission["status"] != "ready":
                    current.block("setup", {"capability": "verified-native-candidate", **admission})
            if any(outcomes[key]["status"] != "PASS" for key in row["requires"]):
                current.block("dependency")
            if not observed["ready"]:
                current.block("setup", {"issues": observed["issues"]})
            if conflict := resource_conflict(recipe, state, isolated):
                current.block("setup", conflict)
            if recipe["operation"] in REBOOT_OPERATIONS and state["pending_cleanup"]:
                current.block("setup", {"capability": "reboot-without-pending-cleanup"})
            missing = sorted(name for name in required_tools(recipe) if not observed["tool_ready"].get(name))
            if missing:
                current.block("setup", {"capability": "native-case-tools", "missing": missing})
            required = required_capabilities(recipe)
            mapper = identity.system == "DragonFly" and ("setting.dragonfly.device-mapper" in required
                        or recipe["operation"] in {"cli-storage", "helper-storage", "desktop-storage", "sqlite-profile"})
            if mapper:
                # Preflight is read-only. Check the current boot during case preparation.
                required = required - {"setting.dragonfly.device-mapper"}
            if required:
                deferred = (required & INSTALLED_CAPABILITIES) - capabilities.keys()
                if deferred:
                    for item in native_capabilities(host, identity, owner, environment, current.work, deferred):
                        if item['id'] in deferred:
                            current.add_evidence('installed-provider', item)
                            capabilities[item['id']] = item['status']
                unavailable = {name: capabilities.get(name, 'missing') for name in sorted(required)
                               if capabilities.get(name) != 'ready'}
                if unavailable:
                    current.block('setup', {'capability': 'native-case-capabilities', 'unavailable': unavailable})
            retirement = None
            if recipe["operation"] == "release-build":
                retirement = retire_build_target(job, eligible=not (state["retained"] or state["pending_cleanup"]))
                atomic_json(facts / "evidence/source-target-retirement.json", retirement)
                if not retirement["clean"]:
                    state["pending_cleanup"].append("source-build-target")
                    current.block("setup", {"capability": "closed-source-build-target", "observed": retirement})
            capacity = capacity_after_retirement(lambda: case_capacity(roots, job, environment, host.id, recipe),
                                                 retirement, plan['deadline'])
            current.add_evidence("capacity", capacity)
            if not capacity["ready"] and capacity["admission_enforced"]:
                current.block("setup", {"capability": "case-storage-capacity"})
            if recipe["operation"] in {"workspace-check", "workspace-tests", "release-build"}:
                target = job / "cargo-target"
                try:
                    private_directory(target)
                except (OSError, ValueError):
                    current.block("setup", {"capability": "private-cargo-target", "path": str(target)})
            if mapper:
                prepare_mapper(current, identity, environment)
            if qa and recipe["operation"] == "admit-product":
                return install_assignment(current, context)
            if qa and recipe["operation"] == "restore-product":
                return restore_assignment(current, context)
            if qa and "campaign" in selection and recipe["operation"] == selection["campaign"]:
                if selection["campaign"] == "power-loss":
                    from lurker_lab.suites.campaigns.power_worker import run_power
                    return run_power(current, context)
                if selection["campaign"] == "firefox":
                    from lurker_lab.suites.campaigns.conformance_worker import run_conformance
                    return run_conformance(current, context)
                from lurker_lab.suites.campaigns.campaign_worker import run_campaign
                return run_campaign(current, context)
            dispatch(current, context)
            if recipe["operation"] == "package-install":
                record_installed_package(current, identity, profile["sha256"], state)

        if case.status == "PASS":
            progress(row["key"])
        try:
            outcome = case.run(run, report_script_errors=True)
        except RebootCasePending as pending:
            record = job / (reboot_stage_name(row["key"]) + ".json")
            if record.exists():
                raise ValueError("native reboot case already has an original checkpoint")
            packet = {"schema": 1, "started": started, "plan_sha256": plan_sha, "token": request["token"],
                      "case_key": row["key"], "case": case.checkpoint(), "request": pending.request,
                      "outcomes": outcomes, "completed_keys": list(outcomes),
                      "before": identity.record(), "boot_ids": boot_ids,
                      "restoration": restoration[0].checkpoint() if restoration is not None else None,
                      "state": json.loads(json.dumps(state, default=os.fspath))}
            atomic_json(record, packet)
            return {"schema": 1, "status": "reboot-pending", "round": plan["round"], "host": host.id,
                    "case_key": row["key"], "checkpoint_schema": 2,
                    "checkpoint_sha256": sha256_file(record), "lock_retained": True}
        outcomes[row["key"]] = outcome
        state["retained"].extend(case.retained)
        if case.cleanup in {"unknown", "retained"}:
            state["pending_cleanup"].append(case.prefix)
            if len(case.retained) == 1 and getattr(case, "resources", None) and case.resources.isolated:
                isolated[case.prefix] = case.retained[0]
    progress(None)
    if restoration is not None:
        case, restore = restoration
        try:
            restored = restore(case, inputs, identity, state)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            restored = False
            case.add_evidence("restoration-error", {"problem": str(error)})
        if not restored:
            state["pending_cleanup"].append("saved-package-restoration")
        atomic_json(facts / "evidence/candidate-restoration.json",
                    {"restored": restored, "observations": case.evidence})
    retained = sorted(set(state["pending_cleanup"]))
    if state.get("package_transaction") and not state["package_transaction"]["restored"]:
        retained.append("package-" + state["package_transaction"]["id"])
    if state["retained"]:
        retained.append("native-process-ownership")
    if not qa:
        retirement = retire_build_target(job, eligible=not retained)
        atomic_json(facts / "evidence/build-target-retirement.json", retirement)
        if not retirement["clean"] and not retained:
            retained.append("build-target")
    temporary_retirement = retire_temporary(temporary, eligible=not retained, confirmed_reboot=len(boot_ids) > 1,
                                            temp_root=roots.get("temp_root"))
    atomic_json(facts / "evidence/build-temporary-retirement.json", temporary_retirement)
    if not temporary_retirement["clean"] and not retained:
        retained.append("build-temporary")
    tools = observed["tools"] + [{"name": "lurker-lab", "path": request["tools_path"], "version": plan["suite_commit"], "sha256": request["tools_sha256"]}]
    value = {"schema": 1, "round": plan["round"], "host": host.id, "plan_sha256": plan_sha,
             "os": identity.system, "release": identity.release, "arch": identity.arch,
             "kernel": " ".join((identity.system, identity.release, os.uname().version)),
             "boot_ids": boot_ids, "login_uid": identity.uid,
             "started": started, "ended": utc_text(utc_now()), "profile_sha256": None if qa else profile["sha256"], "setup_sha256": sha256_file(facts / "evidence/preflight.json"),
             "product_commit": plan["product_commit"], "suite_commit": plan["suite_commit"], "tools": tools,
             "packages": state["artifacts"], "cleanup": "retained" if retained else "clean", "retained": retained}
    host_record(value, plan, host.id, plan_sha)
    atomic_json(facts / "host.json", value)
    publish_manifest(facts, plan["round"], host.id, plan_sha)
    destination = facts.parent / "bundle"
    published = publish_host_report(job / "inputs", host.id, facts, destination, value["ended"])
    if not retained:
        lock.release()
    return {"schema": 1, "status": published["results"]["verdict"], "round": plan["round"], "host": host.id,
            "bundle": str(destination), "manifest_sha256": published["manifest_sha256"],
            "report": str(destination / published["report"]), "lock_retained": bool(retained)}


def main():
    request_path, job = Path(sys.argv[1]), Path(sys.argv[2])
    # A forked case holds the same lock if its parent exits unexpectedly.
    with collection_lock(job):
        return run_worker(request_path, job)


def run_worker(request_path, job):
    start_worker(job)
    try:
        request = read_json(request_path)
        resume = request.pop("resume", None)
        if resume is not None and (job.name != reboot_stage_name(resume["case_key"])
                                   or read_json(job.parent / "request.json") != request):
            raise ValueError("native continuation differs from the original dispatch")
        result = execute(request, job.parent if resume is not None else job, resume=resume)
        code = 0 if result["status"] == "reboot-pending" else exit_code(result["status"])
    except Exception as error:
        traceback.print_exc()
        result = {"schema": 1, "status": "failed", "reason": str(error), "lock_retained": True}
        code = 1
    atomic_json(job / "terminal.json", result)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
