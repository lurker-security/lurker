"""Recover an exact native Linux package from an older successful installation."""

import re

from lurker_lab.common.formats.linux_payload import validate_files


SUFFIXES = {"debian": ".deb", "ubuntu": ".deb", "archlinux": ".pkg.tar.zst", "fedora": ".rpm", "opensuse": ".rpm"}


def retained_linux_package(bundle, install, inventory, product_tree):
    host = inventory["host"]
    if host not in SUFFIXES or install["status"] != "PASS":
        return None

    def linked(suffix):
        paths = [path for path in install["evidence"] if path.startswith("evidence/") and path.endswith(suffix)]
        if len(paths) > 1:
            raise ValueError("ambiguous retained Linux package evidence")
        return paths[0] if paths else None

    archive = linked("-candidate" + SUFFIXES[host])
    audit_ref = linked("-native-package-audit.json")
    install_ref = linked("-package-install-observation.json")
    if None in (archive, audit_ref, install_ref):
        return None
    audit, observed = bundle.json(audit_ref), bundle.json(install_ref)
    stored, sha256 = bundle.files[archive], install["artifact_sha256"]
    if (audit["valid"] is not True or audit["sha256"] != sha256 or stored["sha256"] != sha256
            or stored["bytes"] != audit["bytes"]
            or sha256 not in {item["sha256"] for item in inventory["packages"] if item["kind"] == "installed"}):
        raise ValueError("retained Linux package differs from its verified installation")
    files = validate_files(audit["files"])
    checked = observed["files"]
    if (observed["action"] != "install" or type(observed["exit"]) is not int or observed["exit"] != 0
            or checked["bytes_match"] is not True or checked["admin_owned"] is not True
            or checked["expected_files"] != len(files)):
        raise ValueError("retained Linux package lacks verified installed files")

    native = {"architecture": audit["architecture"]}
    if host in {"debian", "ubuntu"}:
        if audit["package"] != "lurker" or native["architecture"] != "amd64":
            raise ValueError("retained DEB identity differs from the native target")
    else:
        if observed["sha256"] != sha256 or observed["path"] != "/usr/lib/lurker/bin/lurker":
            raise ValueError("retained package differs from the native installation path")
        if host == "archlinux":
            dependencies = audit["metadata"]["dependencies"]
            floors = [match[1] for value in dependencies if (match := re.fullmatch(r"glibc>=([0-9]+\.[0-9]+)", value))]
            distribution = "arch"
        else:
            distribution = "opensuse-leap" if host == "opensuse" else host
            if audit["distribution"] != distribution or audit["dependencies"]["glibc"]["flags"] != 12:
                raise ValueError("retained RPM differs from the target or its glibc requirement")
            floors = [audit["dependencies"]["glibc"]["version"]]
        if (native["architecture"] != inventory["arch"] or len(floors) != 1
                or not re.fullmatch(r"[0-9]+\.[0-9]+", floors[0])):
            raise ValueError("retained native package lacks the installed architecture or glibc floor")
        native.update(distribution=distribution, glibc_floor=floors[0])
    identity = {name: inventory[name] for name in ("host", "os", "release", "arch", "round", "plan_sha256",
                                                    "product_commit", "suite_commit", "profile_sha256")}
    return identity | {"schema": 1, "product_tree": product_tree, "path": archive, "sha256": sha256,
                       "bytes": stored["bytes"], "version": audit["version"], "files": files, "native": native}
