"""Admit one saved package under the current worker's host lock."""

import hashlib
from pathlib import Path
import re
from subprocess import SubprocessError

from lurker_lab.common.records import atomic_json, json_bytes, sha256_file
from lurker_lab.common.transport.ssh import NATIVE_IDENTITIES
from .arch_install import verify_arch_registration
from lurker_lab.common.formats.arch_metadata import DEPENDENCIES as ARCH_DEPENDENCIES
from .arch_program import PACMAN
from .candidates import candidate_input_path
from lurker_lab.suites.cases import Case, CaseBlocked, CaseFailed
from lurker_lab.suites.planning.catalog import pilot_recipes
from .deb_install import install_deb, restore_deb
from .installed_files import observe_files
from .installed import macos_candidate
from lurker_lab.suites.linux.linux_install import install_linux, restore_linux
from lurker_lab.suites.macos.macos_install import install_macos, restore_macos
from lurker_lab.suites.netbsd.netbsd_install import install_netbsd, restore_netbsd
from lurker_lab.suites.openbsd.openbsd_install import install_openbsd, restore_openbsd
from .pkg_install import install_pkg, restore_pkg


LAYOUTS = {
    "linux": "/usr/lib/lurker/bin/lurker",
    "pkg": "/usr/local/bin/lurker",
    "netbsd": "/usr/pkg/bin/lurker",
    "openbsd": "/usr/local/bin/lurker",
}
RESTORERS = {
    "debian": restore_deb, "ubuntu": restore_deb,
    "archlinux": restore_linux, "fedora": restore_linux, "opensuse": restore_linux, "gentoo": restore_linux,
    "freebsd": restore_pkg, "dragonflybsd": restore_pkg, "netbsd": restore_netbsd,
    "openbsd": restore_openbsd, "macos": restore_macos,
}


def native_install(case, context, transaction):
    inputs, identity, state = (context[name] for name in ("inputs", "identity", "state"))
    host, lock, assets = identity.host_id, context["lock"], context["assets"]
    if host == "macos":
        if case.plan["schema"] != 3:
            audit_saved_dmg(case, inputs, state, assets)
        install_macos(case, inputs, identity, state, transaction, lock, saved=True)
    elif host in {"debian", "ubuntu"}:
        install_deb(case, inputs, identity, state, assets, transaction, lock, saved=True)
    elif host in {"archlinux", "fedora", "opensuse", "gentoo"}:
        kind = {"archlinux": "arch", "fedora": "rpm", "opensuse": "rpm", "gentoo": "gentoo"}[host]
        install_linux(case, inputs, identity, state, assets, transaction, lock, kind, saved=True)
    else:
        installer = {"freebsd": install_pkg, "dragonflybsd": install_pkg,
                     "netbsd": install_netbsd, "openbsd": install_openbsd}[host]
        installer(case, inputs, identity, state, transaction, lock, saved=True)
    return RESTORERS[host]


def audit_saved_dmg(case, inputs, state, assets):
    from lurker_lab.build.macos_release import AUDIT_JOBS, capture_commands, output_record, retain_uncertain, worker_argv
    candidate = state["candidate"]
    original, request, output, journal = [case.work / name for name in
                                         ("dmg-inputs.json", "dmg-request.json", "dmg-result.json", "dmg-audit")]
    atomic_json(original, candidate["dmg_inputs"])
    parameters = {name: candidate[name] for name in ("sha256", "bytes", "version", "architecture")}
    atomic_json(request, parameters | {"candidate": str(candidate["path"]), "inputs": str(original),
                "inputs_sha256": sha256_file(original), "commit": inputs.product["commit"], "assets": assets})
    result = case.operation("saved-dmg-audit", worker_argv(inputs, "macos_dmg", request, journal, output),
                            inputs.source, inputs.environment, timeout_seconds=7200)
    try:
        audited = output_record(output)
        capture_commands(case, journal, AUDIT_JOBS, "saved-dmg")
    except (OSError, ValueError, KeyError, TypeError):
        audited = {}
    case.add_evidence("saved-dmg-audit-result", audited)
    if audited.get("retained") is not False:
        retain_uncertain(case, journal)
    if (result["exit"] != 0 or audited.get("valid") is not True or audited.get("detached") is not True
            or audited.get("retained") is not False or audited.get("sha256") != candidate["sha256"]
            or audited.get("app") != str(journal / "Lurker.app")):
        case.block("setup", {"capability": "saved-dmg-readonly-audit"})
    state["staged"] = {"archive": candidate["path"], "kind": "macos-dmg", "sha256": candidate["sha256"],
                       "app": journal / "Lurker.app", "files": candidate["files"],
                       "version": candidate["version"], "observation": audited}


def existing_installation(case, context, layout, package):
    if layout != "macos":
        installed = {"layout": layout, "path": LAYOUTS[layout], "sha256": package["sha256"], "files": package["files"]}
        return installed, observe_files(package["files"], layout=layout)
    installed = {"layout": "macos", "path": "/Applications/Lurker.app/Contents/MacOS/lurker",
                 "sha256": package["sha256"], "files": package["files"], "existing": True}
    try:
        files = macos_candidate(installed, context["state"])
    except (OSError, ValueError):
        return installed, {"bytes_match": False, "admin_owned": False}
    if files["bytes_match"] and files["admin_owned"]:
        inputs = context["inputs"]
        result = case.operation("existing-app-signature", ["/usr/bin/codesign", "--verify", "--deep", "--strict",
                                "/Applications/Lurker.app"], inputs.source, inputs.environment, timeout_seconds=600)
        if result["exit"] != 0 or result["retained"]:
            case.block("setup", {"capability": "verified-existing-mac-app-signature"})
    return installed, files


def installation_check(plan, plan_sha, facts, job, host, version, *, checkpoint=None):
    """Use the native install observations without issuing a build case receipt."""
    recipe = next(item for item in pilot_recipes(host, "0" * 64) if item["id"] == "B05")
    recipe["parameters"]["version"] = version
    creation = {"native-package-exit", "native-package-valid"}
    recipe["assertions"] = [step for step in recipe["assertions"] if step["id"] not in creation]
    row = {"key": recipe["key"], "recipe_sha256": hashlib.sha256(json_bytes(recipe)).hexdigest(),
           "assertions": [step["id"] for step in recipe["assertions"]]}
    return Case(plan, row, recipe, plan_sha, facts, job / "candidate-lifecycle", checkpoint=checkpoint)


def compatible_target(identity, package):
    if (identity.host_id, identity.system, identity.arch) != (package['host'], package['os'], package['arch']):
        return False
    # uname -r identifies the producing kernel, not the package's runtime requirements.
    _, _, distribution = NATIVE_IDENTITIES[identity.host_id]
    if distribution and identity.distribution != distribution:
        return False
    if identity.host_id != 'archlinux':
        return True
    # The native Arch package ships userspace files and declares its ABI floor.
    # The current boot and case-specific kernel facilities have separate checks.
    native = package['native']
    floor = native.get('glibc_floor')
    return (identity.system == 'Linux'
            and identity.distribution == native.get('distribution') == 'arch'
            and identity.arch == native.get('architecture')
            and isinstance(floor, str) and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', floor) is not None)


def verify_arch_dependencies(case, inputs, package):
    dependencies = sorted(ARCH_DEPENDENCIES | {'glibc>=' + package['native']['glibc_floor']})
    result = case.operation('existing-arch-runtime-dependencies',
                            [PACMAN, '--config', '/etc/pacman.conf', '--color', 'never', '-T', *dependencies],
                            inputs.source, inputs.environment, timeout_seconds=120)
    if result['exit'] != 0 or result['retained']:
        case.block('setup', {'capability': 'saved-arch-runtime-dependencies'})


def admit_candidate(entry, plan, plan_sha, facts, job, context, observed, measure_install):
    """Return admission evidence and the optional restoration action."""
    if "problem" in entry:
        return {"status": "blocked", **entry}, None
    identity, state = context["identity"], context["state"]
    package = entry["package"]
    evidence = {"origin_round": package["round"], "sha256": package["sha256"],
                "origin_release": package["release"], "current_release": identity.release}
    if not compatible_target(identity, package):
        return evidence | {"status": "blocked", "problem": "candidate target differs from the current host"}, None
    if not observed["ready"]:
        return evidence | {"status": "blocked", "problem": "current host preflight failed"}, None
    host = identity.host_id
    layout = "linux" if identity.system == "Linux" else host if host in {"macos", "netbsd", "openbsd"} else "pkg"
    path = Path(context["archive"]) / candidate_input_path(host, package)
    state["candidate"] = {name: package[name] for name in ("sha256", "bytes", "files", "version")}
    state["candidate"].update(package["native"], path=path)
    case = installation_check(plan, plan_sha, facts, job, host, package["version"])
    restore = None
    try:
        installed, files = existing_installation(case, context, layout, package)
        case.add_evidence("existing-installation", files)
        if files["bytes_match"] and files["admin_owned"]:
            if host == 'archlinux':
                verify_arch_dependencies(case, context['inputs'], package)
                verify_arch_registration(case, context['inputs'], package)
            state["installed"] = installed
            state["verified_installation_lock"] = context["lock"]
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
