"""Recover saved BSD packages and Mac DMGs from older verified receipts."""

from lurker_lab.common.formats.bsd_payload import validate_bsd_files
from lurker_lab.suites.macos.macos_tree import validate_app_files


def linked(bundle, evidence, suffix):
    paths = [path for path in evidence if path.startswith("evidence/") and path.endswith(suffix)]
    if len(paths) != 1:
        raise ValueError("missing or ambiguous retained package evidence: " + suffix)
    return paths[0], bundle.files[paths[0]]


def observation(bundle, receipt, suffix):
    path, _ = linked(bundle, receipt["evidence"], suffix + ".json")
    return bundle.json(path)


def retained_bsd_package(bundle, build, install, inventory, product_tree):
    host = inventory["host"]
    if host not in {"netbsd", "openbsd", "macos"}:
        return None
    native_exit = observation(bundle, install, "-package-install-observation")
    checked = native_exit["files"]
    sha256 = install["artifact_sha256"]
    if (native_exit["action"] != "install" or native_exit["exit"] != 0 or native_exit["sha256"] != sha256
            or checked["bytes_match"] is not True or checked["admin_owned"] is not True
            or sha256 not in {item["sha256"] for item in inventory["packages"] if item["kind"] == "installed"}):
        raise ValueError("retained package lacks a verified native installation")
    if host == "macos":
        path, file = linked(bundle, build["evidence"], "-staged.dmg")
        audit = observation(bundle, build, "-macos-distribution-result")
        inputs = observation(bundle, build, "-macos-build-inputs")
        app = observation(bundle, build, "-macos-app-audit")
        files = app["files"]
        validate_app_files(files)
        version = app["version"]
        if (audit["detached"] is not True or audit["retained"] is not False
                or audit["source_commit"] != inventory["product_commit"]
                or inputs["source_commit"] != inventory["product_commit"]
                or inputs["architecture"] != ("arm64" if inventory["arch"] == "aarch64" else inventory["arch"])):
            raise ValueError("retained DMG differs from its native build and detach evidence")
        native = {"architecture": inputs["architecture"], "dmg_inputs": inputs}
    else:
        path, file = linked(bundle, install["evidence"], "-candidate.tgz")
        audit = observation(bundle, install, "-native-package-audit")
        inputs = observation(bundle, install, "-native-" + host + "-inputs")
        files = audit["files"]
        validate_bsd_files(files, "usr/pkg/" if host == "netbsd" else "usr/local/")
        version = audit["version"]
        fields = ("release", "architecture", "dependencies", "pkgtools_version" if host == "netbsd" else "wantlibs")
        native = {name: inputs[name] for name in fields}
        if any(audit[name] != native[name] for name in fields):
            raise ValueError("retained BSD package differs from its native input manifest")
        native.update(source_commit=inventory["product_commit"], native=inputs)
    if (audit["valid"] is not True or audit["sha256"] != sha256 or file["sha256"] != sha256
            or file["bytes"] != audit["bytes"] or checked["expected_files"] != len(files)):
        raise ValueError("retained candidate differs from the original verified installed payload")
    identity = {name: inventory[name] for name in ("host", "os", "release", "arch", "round", "plan_sha256",
                                                    "product_commit", "suite_commit", "profile_sha256")}
    return identity | {"schema": 1, "product_tree": product_tree, "path": path, "sha256": sha256,
                       "bytes": file["bytes"], "version": version, "files": files, "native": native}
