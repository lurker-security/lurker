"""Admit one saved package under the current worker's host lock."""

import hashlib
from pathlib import Path
from subprocess import SubprocessError

from lurker_lab.common.records import json_bytes
from .candidates import candidate_input_path
from .cases import Case, CaseBlocked, CaseFailed
from .catalog import pilot_recipes
from .deb_install import install_deb, restore_deb
from .installed_files import observe_files
from .linux_install import install_linux, restore_linux
from .netbsd_install import install_netbsd, restore_netbsd
from .openbsd_install import install_openbsd, restore_openbsd
from .pkg_install import install_pkg, restore_pkg


LAYOUTS = {
    "linux": "/usr/lib/lurker/bin/lurker",
    "pkg": "/usr/local/bin/lurker",
    "netbsd": "/usr/pkg/bin/lurker",
    "openbsd": "/usr/local/bin/lurker",
}


def native_install(case, context, transaction):
    inputs, identity, state = (context[name] for name in ("inputs", "identity", "state"))
    host, lock, assets = identity.host_id, context["lock"], context["assets"]
    if host in {"debian", "ubuntu"}:
        install_deb(case, inputs, identity, state, assets, transaction, lock, saved=True)
        return restore_deb
    if host in {"archlinux", "fedora", "opensuse", "gentoo"}:
        kind = {"archlinux": "arch", "fedora": "rpm", "opensuse": "rpm", "gentoo": "gentoo"}[host]
        install_linux(case, inputs, identity, state, assets, transaction, lock, kind, saved=True)
        return restore_linux
    installer, restore = {
        "freebsd": (install_pkg, restore_pkg), "dragonflybsd": (install_pkg, restore_pkg),
        "netbsd": (install_netbsd, restore_netbsd), "openbsd": (install_openbsd, restore_openbsd),
    }[host]
    installer(case, inputs, identity, state, transaction, lock, saved=True)
    return restore


def installation_check(plan, plan_sha, facts, job, host):
    """Use the native install observations without issuing a build case receipt."""
    recipe = next(item for item in pilot_recipes(host, "0" * 64) if item["id"] == "B05")
    creation = {"native-package-exit", "native-package-valid"}
    recipe["assertions"] = [step for step in recipe["assertions"] if step["id"] not in creation]
    row = {"key": recipe["key"], "recipe_sha256": hashlib.sha256(json_bytes(recipe)).hexdigest(),
           "assertions": [step["id"] for step in recipe["assertions"]]}
    return Case(plan, row, recipe, plan_sha, facts, job / "candidate-lifecycle")


def admit_candidate(entry, plan, plan_sha, facts, job, context, observed, measure_install):
    """Return admission evidence and the optional restoration action."""
    if "problem" in entry:
        return {"status": "blocked", **entry}, None
    identity, state = context["identity"], context["state"]
    package = entry["package"]
    evidence = {"origin_round": package["round"], "sha256": package["sha256"]}
    if (identity.system, identity.release, identity.arch) != (package["os"], package["release"], package["arch"]):
        return evidence | {"status": "blocked", "problem": "candidate target differs from the current host"}, None
    if not observed["ready"]:
        return evidence | {"status": "blocked", "problem": "current setup verification failed"}, None
    host = identity.host_id
    if host == "macos":
        return evidence | {"status": "blocked", "problem": "saved DMG admission is unavailable"}, None
    layout = "linux" if identity.system == "Linux" else host if host in {"netbsd", "openbsd"} else "pkg"
    path = Path(context["archive"]) / candidate_input_path(host, package)
    state["candidate"] = {name: package[name] for name in ("sha256", "bytes", "files", "version")}
    state["candidate"].update(package["native"], path=path)
    case = installation_check(plan, plan_sha, facts, job, host)
    restore = None
    try:
        files = observe_files(package["files"], layout=layout)
        case.add_evidence("existing-installation", files)
        if files["bytes_match"] and files["admin_owned"]:
            state["installed"] = {"layout": layout, "path": LAYOUTS[layout],
                                  "sha256": package["sha256"], "files": package["files"]}
            mode = "verified-in-place"
        else:
            capacity = measure_install(case.recipe)
            case.add_evidence("capacity", capacity)
            if not capacity["ready"]:
                return evidence | {"status": "blocked", "problem": "insufficient space for saved package installation"}, None
            transaction = hashlib.sha256((plan_sha + "/saved-package").encode()).hexdigest()[:32]
            restore = native_install(case, context, transaction)
            mode = "installed-saved-package"
    except (CaseBlocked, CaseFailed, OSError, ValueError, KeyError, TypeError, SubprocessError) as error:
        state["retained"].extend(case.retained)
        if case.cleanup in {"unknown", "retained"}:
            state["pending_cleanup"].append("saved-package-admission")
        return evidence | {"status": "blocked", "problem": str(error) or case.reason,
                           "observations": case.evidence, "steps": case.steps}, None
    state["artifacts"].append({"name": "saved-installed-candidate", "kind": "installed",
                               "sha256": package["sha256"], "bytes": package["bytes"]})
    return evidence | {"status": "ready", "installation": mode, "observations": case.evidence,
                       "steps": case.steps}, (case, restore) if restore is not None else None
