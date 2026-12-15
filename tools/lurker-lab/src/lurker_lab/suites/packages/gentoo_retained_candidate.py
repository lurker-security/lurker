"""Recover a saved Portage candidate from older verified installation receipts."""

import re

from lurker_lab.common.formats.linux_payload import validate_files


def retained_gentoo_package(bundle, installation_receipt, inventory, product_tree):
    """Use a complete verified B05 record when it predates reusable-package evidence."""
    if inventory["host"] != "gentoo" or installation_receipt["status"] != "PASS":
        return None
    evidence = installation_receipt["evidence"]

    def linked(suffix):
        matches = [name for name in evidence if name.startswith("evidence/") and name.endswith(suffix)]
        if len(matches) > 1:
            raise ValueError("Gentoo installation has ambiguous retained package evidence")
        return matches[0] if matches else None

    archive = linked("-candidate.gentoo.tar.gz")
    audit_ref = linked("-native-package-audit.json")
    install_ref = linked("-package-install-observation.json")
    if None in (archive, audit_ref, install_ref):
        return None

    audit = bundle.json(audit_ref)
    installed = bundle.json(install_ref)
    package_file = bundle.files[archive]
    sha256 = installation_receipt["artifact_sha256"]
    if sha256 not in {item["sha256"] for item in inventory["packages"] if item["kind"] == "installed"}:
        raise ValueError("Gentoo installation digest is absent from the producing host inventory")
    if (sha256 != package_file["sha256"] or sha256 != audit["sha256"] or sha256 != installed["sha256"]
            or audit["bytes"] != package_file["bytes"] or audit["source_commit"] != inventory["product_commit"]
            or audit["architecture"] != inventory["arch"] or audit["valid"] is not True
            or audit["recipe_exact"] is not True):
        raise ValueError("retained Gentoo package differs from the verified B05 build and installation")
    files = audit["files"]
    validate_files(files)
    observed_files = installed["files"]
    if (installed["action"] != "install" or installed["stage"] != "installed"
            or type(installed["exit"]) is not int or installed["exit"] != 0
            or installed["path"] != "/usr/lib/lurker/bin/lurker"
            or observed_files["bytes_match"] is not True or observed_files["admin_owned"] is not True
            or observed_files["expected_files"] != len(files)):
        raise ValueError("retained Gentoo package lacks a verified installed file inventory")
    portage = installed["portage"]
    if (portage["atom"] != f'=app-crypt/lurker-{audit["version"]}::lurker-local'
            or any(portage["distfile"].get(key) != value for key, value in audit["distfile"].items())):
        raise ValueError("Gentoo installation used a different Portage distfile")
    floors = [match[1] for dependency in audit["metadata"]["dependencies"]
              if (match := re.fullmatch(r">=sys-libs/glibc-([0-9]+\.[0-9]+)", dependency))]
    if len(floors) != 1:
        raise ValueError("retained Gentoo package lacks its verified glibc floor")

    record = {name: inventory[name] for name in (
        "host", "os", "release", "arch", "round", "plan_sha256", "product_commit",
        "suite_commit", "profile_sha256",
    )}
    return {
        **record,
        "schema": 1, "product_tree": product_tree, "path": archive,
        "sha256": sha256, "bytes": package_file["bytes"], "version": audit["version"], "files": files,
        "native": {
            "architecture": audit["architecture"], "distribution": "gentoo",
            "glibc_floor": floors[0], "source_commit": audit["source_commit"],
        },
    }
