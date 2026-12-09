"""The fixed development catalog. Full qualification refuses incomplete coverage."""

import copy
import hashlib

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from .assertions import validate_expected
from .schema import case_key, digest, fields, sequence, slug


DIMENSIONS = ("backend", "filesystem", "role", "source", "privilege", "frontend", "credential", "cipher", "variant")
WORKSPACE = ["lurker-cli", "lurker-core", "lurker-desktop", "lurker-helper"]
PRODUCTS = ["lurker", "lurker-desktop", "lurker-helper"]
PILOT_IDS = ("B01", "B02", "B03", "B04", "B05", "B06", "E01", "S01")
LINUX = {"archlinux", "debian", "ubuntu", "fedora", "opensuse", "gentoo"}
BACKENDS = {
    "linux": ["luks", "luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "freebsd": ["geli", "pefs", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "netbsd": ["cgd", "cryfs"], "openbsd": ["softraid", "raid1c", "veracrypt", "cryfs"],
    "dragonflybsd": ["luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
    "macos": ["apple", "apfs", "veracrypt", "gocryptfs", "cryfs", "cryptomator"],
}
BITCOIN = {"name": "bitcoin.pdf", "url": "https://bitcoin.org/bitcoin.pdf", "bytes": 184292,
           "sha256": "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553"}


def key_for(host, identifier, *, backend=None):
    if identifier in {'E09', 'E10'}:
        if backend not in {'age', 'gnupg', 'openssl'}:
            raise ValueError('file case requires an independent file backend')
    elif identifier == 'E11':
        if backend not in {'gnupg', 'openssl'}:
            raise ValueError('dependency isolation requires one missing optional file backend')
    elif backend is not None:
        raise ValueError('this case does not select a file backend variant')
    values = dict.fromkeys(DIMENSIONS, "none")
    values.update(privilege="login-user", variant="default")
    if identifier in {"B05", "B06"}:
        values["privilege"] = "mixed"
    if identifier in {"S01", "S08", "E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08"}:
        values["frontend"] = "cli"
    if identifier == 'S02':
        values['frontend'] = 'helper'
    if identifier == "E01":
        values.update(backend="age", source="file", credential="passphrase")
    if identifier == "E02":
        values.update(backend="age", source="file", credential="recipients")
    if identifier == "E03":
        values.update(backend="gnupg", source="file", credential="passphrase-and-file")
    if identifier == "E04":
        values.update(backend="gnupg", source="file", credential="recipients")
    if identifier == "E05":
        values.update(backend="gnupg", source="file", credential="recipients-and-file")
    if identifier == "E06":
        values.update(backend="openssl", source="file", credential="passphrase-and-shared-key")
    if identifier == "E07":
        values.update(backend="openssl", source="file", credential="certificates")
    if identifier == "E08":
        values.update(backend="openssl", source="file", credential="certificates-and-shared")
    if identifier in {'E09', 'E10'}:
        values.update(backend=backend, source='file', credential='passphrase', frontend='cli')
    if identifier == 'E11':
        values.update(backend=backend, source='file', privilege='mixed', credential='passphrase', frontend='cli', variant='missing-dependency')
    if host == "macos" and identifier in {"S01", "S02", "S08", "E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08", "E09"}:
        values["variant"] = "happy-only"
    if host == 'macos' and identifier in {'E10', 'E11'}:
        values['variant'] = 'negative-policy-blocked'
    return "/".join([host, identifier, *(values[name] for name in DIMENSIONS)])


def allowed_skips(host):
    result = []
    if host != "freebsd":
        result.extend("test_freebsd_cryptomator_build.RetainedNativeInputs." + name for name in (
            "test_native_profile_preserves_actual_freebsd_layout",
            "test_native_profile_rejects_linux_mode_width",
            "test_source_transform_has_genuine_platform_and_no_linux_abi",
            "test_genuine_provider_is_registered_in_rebuilt_descriptor"))
        result.extend("test_build_freebsd_lkl.ExternalHostToolInputs." + name for name in (
            "test_native_host_fuse_metadata_rejects_wrong_abi_or_loader_provider",
            "test_native_channel_delegation_init_failure_and_single_descriptor_close",
            "test_native_restore_failure_poison_keeps_process_alive_and_blocks_requests"))
    if host != "openbsd":
        result.extend((
            "test_build_openbsd_lkl.NativeTools.test_actual_gnu_object_format_and_tool_inventory",
            "test_build_openbsd_lkl.NativeMemory.test_real_stack_bounds_and_collision_preserving_mmap",
            "test_build_openbsd_lkl.NativeTimer.test_monotonic_refcounted_timer_and_explicit_quiescence"))
        result.append("test_build_openbsd_lkl.NativeTools.test_declared_native_bc_is_recorded_and_only_privately_aliased")
        result.extend("test_build_openbsd_lkl.AdapterInputs." + name for name in (
            "test_real_pinned_patch_context_and_shutdown_boundary",
            "test_native_signal_aliases_restored_after_reviewed_import",
            "test_native_endian_and_unchanged_elf_file_format_header"))
    if host not in LINUX:
        result.extend("test_cryfs_exclusive_publication.ExclusivePublicationTests." + name for name in (
            "test_absent_collision_and_replace_preserve_durability_order",
            "test_eight_creators_retain_exactly_one_complete_winner",
            "test_only_unsupported_primitives_use_atomic_hardlink_fallback",
            "test_permission_and_io_errors_do_not_fallback_or_publish",
            "test_existing_winner_never_uses_fallback"))
    if host == "macos":
        result.extend((
            "test_stage_unix.PackagingPolicy.test_real_elf_dependency_audit_executes_metadata_tools_only",
            "test_linux_private_elf.PrivateElfTests.test_real_native_elf_soname_is_read_without_executing_payload",
        ))
    return sorted(result)


def assertion(identifier, expected=True, comparison="exact"):
    return {"id": identifier, "comparison": comparison, "expected": expected}


def bounded_close_recipe(host):
    if host not in HOST_IDS or host == 'macos':
        raise ValueError('bounded close control requires Linux or BSD')
    return {'schema': 1, 'key': key_for(host, 'R05'), 'id': 'R05', 'host': host, 'suite': 'regression',
            'operation': 'workspace-tests', 'artifact_kind': 'source', 'timeout_seconds': 7200,
            'requires': [], 'fixture': 'source', 'privilege': 'login-user', 'phase': 'source', 'cleanup': 'none',
            'parameters': {'exact_test': 'session_close::tests::timeout_leaves_worker_alive_to_complete'},
            'assertions': [assertion('source-clean'), assertion('cargo-test-exit', 0), assertion('test-count', 1),
                           assertion('test-records-complete'), assertion('test-failure-count', 0),
                           assertion('bounded-close-control-observed')]}


def pilot_recipes(host, lockfile_sha256):
    if host not in HOST_IDS:
        raise ValueError("unknown native pilot profile")
    digest(lockfile_sha256)
    family = "linux" if host in LINUX else host
    target = "x86_64-unknown-" + ({"dragonflybsd": "dragonfly"}.get(family, family))
    if family == "linux":
        target += "-gnu"
    if host == "macos":
        target = "aarch64-apple-darwin"
    definitions = [
        ("B01", "build", "workspace-check", "source", 7200, [], "source", "none",
         {"workspace": WORKSPACE, "target": target, "lockfile_sha256": lockfile_sha256},
         [assertion("source-clean"), assertion("compiler-target", target), assertion("cargo-check-exit", 0),
          assertion("compiler-artifacts-complete"), assertion("workspace-members", WORKSPACE, "set"), assertion("lockfile-preserved")]),
        ("B02", "build", "workspace-tests", "source", 7200, [], "source", "none", {},
         [assertion("source-clean")] + ([assertion("native-observer-ready")] if host == "dragonflybsd" else []) +
         [assertion("cargo-test-exit", 0),
          assertion("test-count", {"min": 1, "max": 1000000}, "integer-range"),
          assertion("test-records-complete"), assertion("test-failure-count", 0)]),
        ("B03", "build", "script-tests", "source", 7200, [], "source", "none", {"allowed_skips": allowed_skips(host)},
         [assertion("source-clean"), assertion("unittest-exit", 0),
          assertion("test-count", {"min": 1, "max": 1000000}, "integer-range"),
          assertion("unexpected-skips", []), assertion("individual-records-complete")]),
        ("B04", "build", "release-build", "staged", 86400, [], "source", "none" if host == "macos" else "duplicate-staging-removed",
         {"backends": sorted(BACKENDS[family]), "products": PRODUCTS},
         [assertion("source-clean"), assertion("native-build-exit", 0), assertion("staged-manifest-valid"),
          assertion("staged-products", PRODUCTS, "set"), assertion("backend-set", sorted(BACKENDS[family]), "set")]),
        ("B05", "build", "package-install", "package", 86400, ["B04"], "native-package", "package-held-for-tests", {"name": "lurker", "version": "0.1.0"},
         [assertion("source-clean"), assertion("initial-installation-restorable"), assertion("native-package-exit", 0), assertion("native-package-valid"),
          assertion("candidate-install-exit", 0), assertion("installed-bytes-match"), assertion("installed-admin-owned")]),
        ("B06", "build", "package-cycle", "installed", 7200, ["B05"], "native-package", "restore-initial-installation", {},
         [assertion("all-live-resources-closed"), assertion("candidate-remove-exit", 0), assertion("owned-package-files-absent"),
          assertion("candidate-reinstall-exit", 0), assertion("reinstalled-bytes-match"), assertion("initial-installation-restored")]),
        ("S01", "smoke", "cli-smoke", "installed", 600, ["B05"], "installed", "inventory-unchanged",
         {"commands": ["create", "mount", "unmount", "encrypt", "decrypt"], "unknown": "lurker-lab-unrecognized-subcommand"},
         [assertion("installed-artifact-match")] + ([assertion("storage-inventory-readable")] if host in {"freebsd", "dragonflybsd", "netbsd", "openbsd", "macos"} else []) + [assertion("help-exit", 0),
          assertion("help-subcommands", ["create", "mount", "unmount", "encrypt", "decrypt"], "set"),
          assertion("unknown-completed"), assertion("unknown-exit", {"min": 1, "max": 255}, "integer-range"), assertion("storage-unchanged")]),
        ("E01", "file", "age-passphrase", "installed", 600, ["B05"], "bitcoin-pdf", "private-files-removed",
         {"input": BITCOIN, "private_diagnostics": {"age-wrong-decrypt": {"wrong": "Decrypting age file:"}}},
         [assertion("installed-artifact-match"), assertion("pinned-input-match"), assertion("encrypt-terminal-protocol"), assertion("encrypt-exit", 0),
          assertion("cipher-private"), assertion("ciphertext-nonempty-and-distinct"), assertion("correct-decrypt-terminal-protocol"), assertion("correct-decrypt-exit", 0),
          assertion("restored-byte-match"), assertion("restored-private"),
          assertion("wrong-decrypt-terminal-protocol"), assertion("wrong-decrypt-completed"), assertion("wrong-decrypt-exit", {"min": 1, "max": 255}, "integer-range"), assertion("wrong-diagnostic"),
          assertion("wrong-output-absent"), assertion("wrong-private-staging-absent"), assertion("source-unchanged"), assertion("cleanup-complete")]),
    ]
    phases = {"B01": "source", "B02": "source", "B03": "source", "B04": "build", "B05": "install", "B06": "finalize"}
    recipes = copy.deepcopy([{"schema": 1, "key": key_for(host, identifier), "id": identifier, "host": host, "suite": suite,
             "operation": operation, "artifact_kind": artifact_kind, "timeout_seconds": timeout,
             "requires": [key_for(host, dependency) for dependency in requires], "fixture": fixture,
             "privilege": "mixed" if identifier in {"B05", "B06"} else "login-user", "phase": phases.get(identifier, "exercise"),
             "cleanup": cleanup, "parameters": parameters, "assertions": assertions}
            for identifier, suite, operation, artifact_kind, timeout, requires, fixture, cleanup, parameters, assertions in definitions])
    if host == "macos":
        for recipe in recipes:
            if recipe["id"] == "B04":
                recipe["parameters"]["version"] = "0.1.0"
            if recipe["id"] in {"S01", "E01"}:
                recipe["parameters"]["happy_only"] = True
                prefix, parameter = ("unknown-", "unknown") if recipe["id"] == "S01" else ("wrong-", "private_diagnostics")
                recipe["assertions"] = [item for item in recipe["assertions"] if not item["id"].startswith(prefix)]
                recipe["parameters"].pop(parameter)
    return recipes


def pilot_catalog(hosts, lockfile_sha256, registered):
    hosts = sequence(list(hosts), slug, unique=True)
    if not hosts:
        raise ValueError("pilot requires a native host selection")
    recipes, rows = {}, []
    for host in sorted(hosts):
        available = registered.get(host, set()) if isinstance(registered, dict) else registered
        for recipe in pilot_recipes(host, lockfile_sha256):
            if recipe["operation"] not in available:
                raise ValueError("pilot operation is not implemented: " + recipe["operation"])
            case_key(recipe["key"])
            for item in recipe["assertions"]:
                fields(item, "id comparison expected")
                slug(item["id"])
                validate_expected(item["comparison"], item["expected"])
            recipe_sha256 = hashlib.sha256(json_bytes(recipe)).hexdigest()
            recipes[recipe_sha256] = recipe
            rows.append({name: recipe[name] for name in ("key", "id", "host", "suite", "requires")} |
                        {"recipe_sha256": recipe_sha256, "assertions": [item["id"] for item in recipe["assertions"]]})
    return {"schema": 1, "kind": "pilot", "recipes": recipes}, sorted(rows, key=lambda row: row["key"])


def qualification_catalog(*, mac_usb_assigned=False):
    from .development_catalog import development_catalog
    from .operations import supported_operations
    from .qualification_scope import metadata_scope_keys, reboot_scope_keys, refusal_scope_keys, storage_scope_keys
    from .storage_options_recipe import HOSTS as STORAGE_OPTION_HOSTS

    registered = {host: supported_operations(host) for host in HOST_IDS}
    _, rows = development_catalog(HOST_IDS, "0" * 64, registered, suite="implemented")
    admitted = {row["key"] for row in rows}
    for selection in ("linux-btrfs", "linux-create-refusal", "linux-luks-metadata"):
        _, selected = development_catalog(sorted(LINUX), "0" * 64, registered, suite=selection)
        admitted.update(row["key"] for row in selected)
    _, options = development_catalog(sorted(STORAGE_OPTION_HOSTS), '0' * 64, registered, suite='storage-options')
    admitted.update(row['key'] for row in options)
    for host, selection in (("openbsd", "openbsd"), ("freebsd", "freebsd-profile"), ("netbsd", "netbsd")):
        _, selected = development_catalog([host], '0' * 64, registered, suite=selection)
        admitted.update(row['key'] for row in selected)
    required = {key for host in HOST_IDS for key in storage_scope_keys(
        host, mac_usb_assigned=mac_usb_assigned and host == "macos")}
    refusal_keys = {key for host in HOST_IDS for key in refusal_scope_keys(host)}
    metadata_keys = {key for host in HOST_IDS for key in metadata_scope_keys(host)}
    reboot_keys = {key for host in HOST_IDS for key in reboot_scope_keys(host)}
    missing = []
    groups = (("V01–V03", required), ("V04–V08", refusal_keys), ("V09", metadata_keys), ("V10", reboot_keys))
    for group, expected in groups:
        absent = expected - admitted
        if absent:
            missing.append(f"{len(absent)} {group} recipes, starting with {min(absent)}")
    if missing:
        raise ValueError("the full qualification catalog is not complete. It lacks "
                         + "; ".join(missing) + ". Use an explicit development pilot.")
    raise ValueError("the full qualification catalog is not complete. Required frontend, regression "
                     "and platform cases need executable recipes.")
