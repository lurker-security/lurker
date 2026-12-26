"""The fixed development catalog. Full qualification refuses incomplete coverage."""

import copy
import hashlib

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.common.assertions import validate_expected
from lurker_lab.common.recipes.release_profile import BACKENDS, LINUX, PRODUCTS
from lurker_lab.common.recipes.source_recipes import WORKSPACE, allowed_skips, assertion, source_definitions
from lurker_lab.suites.schema import case_key, digest, fields, sequence, slug


LINUX_VAULTS = ("luks", "veracrypt")
DIMENSIONS = ("backend", "filesystem", "role", "source", "privilege", "frontend", "credential", "cipher", "variant")
PILOT_IDS = ("B01", "B02", "B03", "B04", "B05", "B06", "E01", "S01")
CLI_ACTIONS = (
    "create open close encrypt decrypt "
    "session addKey removeKey changeKey testKey "
    "generatePassphrase generateKeyFile generateKeyPair metadataDump metadataBackup "
    "metadataRestore metadataRepair recipientExport recipientSet "
    "signatureCreate signatureVerify benchmark check scramble shred"
).split()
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
    if host == 'macos' and identifier == 'E11':
        values['privilege'] = 'login-user'
    return "/".join([host, identifier, *(values[name] for name in DIMENSIONS)])


def archive_definitions(host, lockfile_sha256):
    """Reconstruct the dependencies of a frozen source archive."""
    family = "linux" if host in LINUX else host
    return [
        *source_definitions(host, lockfile_sha256),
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
    ]


def product_definitions():
    return [
        ("B05", "platform", "admit-product", "package", 7200, [], "native-package", "package-held-for-tests",
         {"name": "lurker"}, [assertion("initial-installation-restorable"), assertion("candidate-ready"),
                              assertion("installed-bytes-match"), assertion("installed-admin-owned")]),
        ("B06", "platform", "restore-product", "installed", 7200, ["B05"], "native-package",
         "restore-initial-installation", {}, [assertion("all-live-resources-closed"),
                                               assertion("initial-installation-restored")]),
    ]


def pilot_recipes(host, lockfile_sha256=None):
    lifecycle = product_definitions() if lockfile_sha256 is None else archive_definitions(host, lockfile_sha256)
    definitions = [
        *lifecycle,
        ("S01", "smoke", "cli-smoke", "installed", 600, ["B05"], "installed", "inventory-unchanged",
         {"commands": CLI_ACTIONS, "unknown": "lurker-lab-unrecognized-subcommand"},
         [assertion("installed-artifact-match")] + ([assertion("storage-inventory-readable")] if host in {"freebsd", "dragonflybsd", "netbsd", "openbsd", "macos"} else []) + [assertion("help-exit", 0),
          assertion("help-subcommands", CLI_ACTIONS, "set"),
          assertion("unknown-completed"), assertion("unknown-exit", 1),
          assertion("unknown-diagnostic", 'lurker: Unknown action "lurker-lab-unrecognized-subcommand". Run lurker help.'),
          assertion("storage-unchanged")]),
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


def qualification_catalog(lockfile_sha256=None, *, mac_usb_assigned=False, reboot_hosts=None):
    from lurker_lab.suites.operations import supported_operations
    from .qualification_candidates import qualification_candidates
    from .qualification_requirements import other_qualification_gaps
    from .qualification_scope import metadata_scope_keys, reboot_scope_keys, refusal_scope_keys, storage_scope_keys
    from .reboot_policy import apply_reboot_assignments

    registered = {host: supported_operations(host) for host in HOST_IDS}
    if lockfile_sha256 is not None:
        digest(lockfile_sha256)
    catalog, rows = qualification_candidates(lockfile_sha256, registered)
    catalog, rows = apply_reboot_assignments(catalog, rows, reboot_hosts)
    admitted = {row["key"] for row in rows}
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
    missing.extend(other_qualification_gaps(rows))
    if missing:
        raise ValueError("the full qualification catalog is not complete. It lacks "
                         + "; ".join(missing) + ". Use an explicit development pilot.")
    return catalog, rows
