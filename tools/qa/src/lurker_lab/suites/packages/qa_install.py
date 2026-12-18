"""Bind B05 to one inspected file. Keep the installation transaction for B06."""

from pathlib import Path
import hashlib

from lurker_lab.common.records import read_json
from .candidate_installation import (compatible_target, existing_installation, native_install,
                                     verify_arch_dependencies, verify_arch_registration)
from .portable import inspect_assignment
from .portable_dmg import RetainedAttachment
from lurker_lab.common.formats.deb_package import PackageProbeTimeout
from lurker_lab.common.checks.native_probe import NativeProbeTimeout


def mac_site_directory(path):
    # macOS can expose /srv via synthetic.conf. Resolve just this system
    # alias. The site directories and every package entry must remain real.
    prefix = Path("/srv")
    if path.is_relative_to(prefix):
        path = prefix.resolve(strict=True) / path.relative_to(prefix)
    if not path.is_absolute() or path != path.resolve(strict=True) or not path.is_dir():
        raise ValueError("linked or invalid native Mac audit directory")
    return path


def install_assignment(case, context):
    assignment = context["assignment"]
    if "problem" in assignment:
        case.block("setup", {"capability": "assigned-package", **assignment})
    state, identity, inputs = context["state"], context["identity"], context["inputs"]
    root = Path(context["packages"])
    scratch = case.work / "inspection"
    try:
        if identity.host_id == "macos":
            root = mac_site_directory(root)
            scratch = mac_site_directory(case.work) / "inspection"
        package = inspect_assignment(root, assignment, identity, scratch)
    except (NativeProbeTimeout, PackageProbeTimeout, RetainedAttachment) as error:
        case.cleanup = "unknown"
        case.retained.append({"kind": "package-inspection", "reason": "unresolved",
                              "activity": getattr(error, "activity", None), "journal": str(scratch)})
        raise
    except (ValueError, OSError) as error:
        case.block("setup", {"capability": "native-package", "problem": str(error)})
    if not compatible_target(identity, package):
        case.block("setup", {"capability": "compatible-package-target"})
    case.add_evidence("package-inventory", package)
    path = root / package["path"]
    candidate = {name: package[name] for name in ("sha256", "bytes", "files", "version")}
    candidate.update(package["native"], path=path)
    state["candidate"] = candidate
    state["product_commit"] = inputs.product["commit"] = package["product_commit"]
    host = identity.host_id
    layout = "linux" if identity.system == "Linux" else host if host in {"macos", "netbsd", "openbsd"} else "pkg"
    installed, files = existing_installation(case, context, layout, package)
    case.add_evidence("existing-installation", files)
    if files["bytes_match"] and files["admin_owned"]:
        if host == "archlinux":
            verify_arch_dependencies(case, inputs, package)
            verify_arch_registration(case, inputs, package)
        state["installed"] = installed
        state["verified_installation_lock"] = context["lock"]
        state["artifacts"].append({"name": "verified-in-place", "kind": "installed",
                                   "sha256": package["sha256"], "bytes": package["bytes"]})
        # Do not claim an installer exit or a destructive cycle on a pre-existing installation.
        case.block("setup", {"capability": "isolated-installation", "mode": "verified-in-place",
                             "sha256": package["sha256"]})
    if host == "macos":
        state["staged"] = {"archive": path, "kind": "macos-dmg", "sha256": package["sha256"],
                           "app": scratch / "Lurker.app", "files": package["files"], "version": package["version"],
                           "observation": read_json(scratch / "result.json")}
    case.add_evidence("installation-mode", {"mode": "install-supplied-package", "sha256": package["sha256"]})
    transaction = hashlib.sha256((case.plan_sha256 + "/" + case.planned["key"]).encode()).hexdigest()[:32]
    native_install(case, context, transaction)
