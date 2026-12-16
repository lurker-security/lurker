"""Recover a verified archived FreeBSD or DragonFly native PKG."""

from types import SimpleNamespace

from lurker_lab.suites.planning.catalog import key_for
from lurker_lab.suites.classification import case_path
from lurker_lab.common.formats.bsd_payload import payload_expectations
from lurker_lab.common.formats.pkg_package import validate_dependencies


PKG_HOSTS = {"freebsd": "FreeBSD", "dragonflybsd": "DragonFly"}


def linked_evidence(receipt, suffix):
    names = [name for name in receipt["evidence"] if name.startswith("evidence/") and name.endswith(suffix)]
    if len(names) > 1:
        raise ValueError("legacy PKG receipt has ambiguous evidence: " + suffix)
    return names[0] if names else None


def retained_pkg_package(bundle, installation_receipt, inventory, product_tree):
    """Use the original package only if the verified legacy evidence binds it end to end."""
    host = inventory["host"]
    if host not in PKG_HOSTS or installation_receipt["status"] != "PASS":
        return None
    if installation_receipt["key"] != key_for(host, "B05") or inventory["os"] != PKG_HOSTS[host]:
        raise ValueError("legacy PKG installation has a different target")
    build_path = case_path(key_for(host, "B04"))
    if build_path not in bundle.files:
        return None
    build = bundle.json(build_path)
    if build["status"] != "PASS":
        return None

    package_path = linked_evidence(installation_receipt, "-candidate.pkg")
    audit_path = linked_evidence(installation_receipt, "-native-package-audit.json")
    native_path = linked_evidence(installation_receipt, "-native-pkg-inputs.json")
    prepare_path = linked_evidence(installation_receipt, "-package-prepare-observation.json")
    install_path = linked_evidence(installation_receipt, "-package-install-observation.json")
    source_path = linked_evidence(installation_receipt, "-source-identity.json")
    stage_path = linked_evidence(build, "-staging-audit.json")
    if None in (package_path, audit_path, native_path, prepare_path, install_path, source_path, stage_path):
        return None

    package, audit, native = bundle.files[package_path], bundle.json(audit_path), bundle.json(native_path)
    prepared, installed, source = bundle.json(prepare_path), bundle.json(install_path), bundle.json(source_path)
    stage = bundle.json(stage_path)
    identity = SimpleNamespace(system=inventory["os"], arch=inventory["arch"])
    files = payload_expectations({"observation": stage, "sha256": build["artifact_sha256"]},
                                 {"commit": inventory["product_commit"]}, identity)
    validate_dependencies(native["dependencies"])
    sha256 = installation_receipt["artifact_sha256"]
    recorded = any(item["kind"] == "installed" and item["sha256"] == sha256 and item["bytes"] == package["bytes"]
                   for item in inventory["packages"])
    if (not recorded or package["sha256"] != sha256 or audit["sha256"] != sha256 or prepared["sha256"] != sha256
            or package["bytes"] != audit["bytes"] or package["bytes"] != prepared["bytes"]
            or source["expected_commit"] != inventory["product_commit"] or source["expected_tree"] != product_tree
            or audit["valid"] is not True or audit["package"] != "lurker" or audit["files"] != files
            or audit["abi"] != native["abi"] or audit["dependencies"] != native["dependencies"]):
        raise ValueError("legacy PKG differs from its verified build and package installation")
    observed = installed["files"]
    if (prepared["ready"] is not True or prepared["transaction"] != installed["transaction"]
            or installed["action"] != "install" or type(installed["exit"]) is not int or installed["exit"] != 0
            or observed["bytes_match"] is not True or observed["admin_owned"] is not True
            or observed["expected_files"] != len(files)):
        raise ValueError("legacy PKG lacks the original verified installed file inventory")
    return {
        **{name: inventory[name] for name in ("host", "os", "release", "arch", "round", "plan_sha256",
                                              "product_commit", "suite_commit", "profile_sha256")},
        "schema": 1, "product_tree": product_tree, "path": package_path, "bytes": package["bytes"],
        "sha256": sha256, "version": audit["version"], "files": files,
        "native": {name: native[name] for name in ("abi", "altabi", "osreldate", "dependencies")} | {"system": identity.system},
    }
