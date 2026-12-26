"""Bind B05 to one inspected file. Keep the installation transaction for B06."""

from pathlib import Path
import hashlib

from lurker_lab.common.records import read_json
from .candidate_installation import (LINUX_KINDS, compatible_target, existing_installation, native_install,
                                     verify_arch_dependencies, verify_arch_registration)
from .installed_helper import installed_package_unchanged
from .package_lifecycle import check_closed, restore_package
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


def installation_layout(identity):
    if identity.system == "Linux":
        return "linux"
    return identity.host_id if identity.host_id in {"macos", "netbsd", "openbsd"} else "pkg"


def installation_id(plan_sha256, key):
    return hashlib.sha256((plan_sha256 + "/" + key).encode()).hexdigest()[:32]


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
        package = inspect_assignment(root, assignment, identity, scratch, openbsd_relink=context.get("openbsd_relink"))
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
    installed, files = existing_installation(case, context, installation_layout(identity), package)
    case.add_evidence("existing-installation", files)
    if files["bytes_match"] and files["admin_owned"]:
        if host == "archlinux":
            verify_arch_dependencies(case, inputs, package)
            verify_arch_registration(case, inputs, package)
        state["installed"] = installed
        state["verified_installation_lock"] = context["lock"]
        state["artifacts"].append({"name": "verified-in-place", "kind": "installed",
                                   "sha256": package["sha256"], "bytes": package["bytes"]})
        case.add_evidence("installation-mode", {"mode": "verified-in-place", "sha256": package["sha256"]})
        case.check("initial-installation-restorable", True)
        case.check("candidate-ready", True)
        case.check("installed-bytes-match", files["bytes_match"])
        case.check("installed-admin-owned", files["admin_owned"])
        return
    if host == "macos":
        state["staged"] = {"archive": path, "kind": "macos-dmg", "sha256": package["sha256"],
                           "app": scratch / "Lurker.app", "files": package["files"], "version": package["version"],
                           "observation": read_json(scratch / "result.json")}
    case.add_evidence("installation-mode", {"mode": "install-supplied-package", "sha256": package["sha256"]})
    native_install(case, context, installation_id(case.plan_sha256, case.planned["key"]))


def installation_adapter(host):
    from . import deb_install, pkg_install
    from ..linux import linux_install
    from ..macos import macos_install
    from ..netbsd import netbsd_install
    from ..openbsd import openbsd_install

    return {"debian": deb_install, "ubuntu": deb_install, "archlinux": linux_install,
            "fedora": linux_install, "gentoo": linux_install, "opensuse": linux_install,
            "freebsd": pkg_install, "dragonflybsd": pkg_install, "netbsd": netbsd_install,
            "openbsd": openbsd_install, "macos": macos_install}[host]


def restore_interrupted(case, context, admission, package, mode):
    """Rebuild B06 from the completed B05 receipt. Resolve administrator tools afresh."""
    identity, lock = context["identity"], context["lock"]
    host = identity.host_id
    if (admission["status"] != "PASS" or admission["plan_sha256"] != case.plan_sha256
            or admission["artifact_sha256"] != package["sha256"] or package["sha256"] != case.artifact_sha256
            or mode["sha256"] != package["sha256"] or not compatible_target(identity, package)):
        raise ValueError("The original installation receipt does not match the assigned package")
    state = context["state"]
    state["candidate"] = package["native"] | {name: package[name] for name in ("sha256", "files", "version")}
    if mode["mode"] == "verified-in-place":
        installed, _ = existing_installation(case, context, installation_layout(identity), package)
        state.update(installed=installed, verified_installation_lock=lock)
    elif mode["mode"] == "install-supplied-package":
        transaction = dict(id=installation_id(case.plan_sha256, admission["key"]), lock=lock, restored=False)
        if host not in {"debian", "ubuntu"}:
            transaction.update(python=installation_adapter(host).administrator_python(), kind=LINUX_KINDS.get(host, host))
        state["package_transaction"] = transaction
    else:
        raise ValueError("The package installation mode is unknown")
    restore_assignment(case, context)


def restore_assignment(case, context):
    """Restore only the installation that this worker owns."""
    inputs, identity, state = (context[name] for name in ("inputs", "identity", "state"))
    case.artifact_sha256 = state["candidate"]["sha256"]
    case.cleanup = "unknown"
    if "verified_installation_lock" in state:
        if state["verified_installation_lock"] != context["lock"] or state.get("package_transaction"):
            raise ValueError("Existing installation ownership changed")
        ledger = {name: state.get(name, []) for name in ("retained", "resources", "pending_cleanup")}
        case.add_evidence("live-resource-ledger", ledger)
        case.check("all-live-resources-closed", all(value == [] for value in ledger.values()))
        files = installed_package_unchanged(state)
        case.add_evidence("existing-installation-final", files)
        case.check("initial-installation-restored", files["bytes_match"] is True and files["admin_owned"] is True)
        case.cleanup = "clean"
        return

    action = installation_adapter(identity.host_id).native_action
    check_closed(case, inputs, identity, state, action)
    case.check("initial-installation-restored", restore_package(case, inputs, identity, state, action))
