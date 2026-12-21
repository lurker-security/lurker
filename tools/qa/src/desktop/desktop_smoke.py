"""Use one private X11 display per installed desktop case."""

import os
from pathlib import Path
import platform
import shutil

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from .desktop_recipe import desktop_controls_recipe, desktop_smoke_recipe
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.schema import digest
from lurker_lab.suites.storage.storage_inventory import capture_storage
from .x11_probe import compile_x11_probe
from lurker_lab.suites.bundles import load_json


def installed_desktop(case, state, *, cli=None):
    if cli is not None and (cli.case is not case or cli.state is not state):
        raise ValueError('desktop must use the same installed package as the original CLI case')
    cli_path = installed_candidate(case, state) if cli is None else cli.binary
    binary = str(Path(cli_path).with_name("lurker-desktop"))
    record = state["installed"]["files"].get(binary.lstrip("/"))
    valid = isinstance(record, dict) and record.get("executable") is True
    try:
        digest(record["sha256"])
    except (ValueError, KeyError, TypeError):
        valid = False
    case.check("installed-desktop-admitted", valid)
    descriptor = {"path": binary, "sha256": record["sha256"]}
    case.add_evidence("installed-desktop", descriptor)
    return descriptor


def desktop_prerequisites(environment, *, controls=False):
    path = environment["PATH"] + ":/usr/X11R7/bin:/usr/X11R6/bin:/usr/pkg/bin:/usr/local/bin"
    tools = {}
    for name in (("Xvfb", "xauth", "xdotool") if controls else ("Xvfb", "xauth")):
        selected = shutil.which(name, path=path)
        tools[name] = {"path": selected, "sha256": sha256_file(selected)} if selected else None
    return tools


def prepare_linux_inventory(case, inputs, environment):
    code = ("import sys;sys.path.insert(0,sys.argv.pop(1));"
            "from lurker_lab.suites.linux.linux_desktop_ready import main;raise SystemExit(main())")
    result = case.operation("desktop-inventory-preparation", [inputs.tools["python"], "-I", "-B", "-c", code,
                            str(inputs.tools_archive)], case.work, environment, timeout_seconds=30)
    try:
        with Path(result["log"]).open("rb") as stream:
            data = stream.read(4097)
        value = load_json(data) if len(data) <= 4096 else None
        valid = (isinstance(value, dict) and set(value) == {"schema", "ready", "binfmt_automount", "binfmt_status"}
                 and type(value["schema"]) is int and value["schema"] == 1 and value["ready"] is True
                 and type(value["binfmt_automount"]) is bool
                 and (value["binfmt_status"] in {"enabled", "disabled"} if value["binfmt_automount"] else value["binfmt_status"] is None))
    except (OSError, ValueError, TypeError):
        value, valid = None, False
    case.add_evidence("desktop-inventory-preparation", value if valid else {"ready": False})
    if case.retained:
        case.check("storage-inventory-readable", False, failure_reason="timeout")
    if result["status"] != "completed" or result["exit"] != 0 or not valid:
        case.block("setup", {"capability": "desktop-native-inventory", "reason": "native-preparation-unavailable"})


def desktop_smoke(case, inputs, identity, state):
    controls = case.recipe["id"] in {"S09", "S10"}
    workflow = case.planned["key"].split("/")[-1]
    expected = (desktop_controls_recipe(identity.host_id, workflow=workflow) if controls
                else desktop_smoke_recipe(identity.host_id))
    options = ["--controls", workflow] if controls else []
    labels = expected["parameters"].get("screenshots", [])
    actions = expected["parameters"].get("actions", [])
    if (identity.system != platform.system() or identity.system != expected["parameters"]["system"]
            or identity.uid != os.getuid() or os.geteuid() == 0
            or case.recipe["parameters"] != expected["parameters"] or case.planned["key"] != expected["key"]):
        raise ValueError("desktop smoke requires its assigned native login-user recipe")
    desktop = installed_desktop(case, state)
    tools = desktop_prerequisites(inputs.environment, controls=controls)
    case.add_evidence("desktop-prerequisites", {"tools": tools})
    if any(value is None for value in tools.values()):
        case.block("display", {"capability": "desktop-display-tools", "missing": sorted(name for name, value in tools.items() if value is None)})
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("desktop driver differs from the frozen suite archive")
    environment = private_environment(case, inputs)
    if identity.system == "Linux":
        prepare_linux_inventory(case, inputs, environment)
    _, before = capture_storage(case, inputs, identity, environment, "storage-before")
    if case.retained:
        case.check("storage-inventory-readable", False, failure_reason="timeout")
    if before.get("valid") is not True:
        case.block("setup", {"capability": "native-storage-inventory", "error": before.get("error", "unavailable")})
    case.check("storage-inventory-readable", True)

    def compile_query(argv):
        result = case.operation("compile-display-observer", argv, case.work, environment, timeout_seconds=60)
        return {"exit": result["exit"]}
    try:
        observer = compile_x11_probe(case.work / "x11-observer", inputs.tools["cc"], compile_query)
    except (OSError, ValueError):
        case.check("display-observer-compiled", False)
    case.check("display-observer-compiled", True)
    request = {"schema": 1, "root": str(case.work / "display"), "binary": desktop["path"], "binary_sha256": desktop["sha256"],
               "uid": identity.uid, "observer": {name: observer[name] for name in ("path", "sha256")}, "tools": tools,
               "environment": {name: value for name, value in inputs.environment.items()
                                                     if name in {"PATH", "USER", "LOGNAME"}}, "timeout_seconds": 300 if controls else 180}
    request_path = case.work / "display-request.json"
    atomic_json(request_path, request)
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.desktop.x11_desktop import main;raise SystemExit(main())"
    value = None
    case.cleanup = "unknown"
    ready = removed = False
    try:
        result = case.operation("desktop-run", [inputs.tools["python"], "-c", code, str(inputs.tools_archive),
                                                "--request", str(request_path), *options],
                                case.work, environment, timeout_seconds=request["timeout_seconds"] + 60)
        case.check("display-run-completed", result["status"] == "completed" and not case.retained,
                   exit_value=result["exit"], argv=result["argv"], duration_ms=result["duration_ms"], log=result["published_log"])
        try:
            path = case.work / "display/result.json"
            value = read_json(path) if path.stat().st_size <= (4 if controls else 1) * 1024**2 else None
            valid = (isinstance(value, dict) and value.get("schema") == 1 and value.get("status") in {"passed", "failed", "blocked"}
                     and value.get("cleanup") in {"clean", "retained"} and isinstance(value.get("retained"), list)
                     and all(isinstance(item, dict) and isinstance(item.get("role"), str) and type(item.get("pid")) is int
                             for item in value["retained"])
                     and isinstance(value.get("observations"), dict)
                     and isinstance(value["observations"].get("window", {}), dict)
                     and value.get("scope") == expected["parameters"]["coverage"])
        except (OSError, ValueError, TypeError):
            valid = False
        if not valid:
            value = None
        if actions and value and value["cleanup"] == "clean" and not value["retained"] and not case.retained:
            from ..interfaces.private_cleanup import cleanup_private_trees
            cleanup = cleanup_private_trees(case, names=("payload",))
            removed = cleanup["clean"]
            case.add_evidence("private-file-cleanup", cleanup)
            if not removed:
                case.retained.append({"kind": "desktop-files", "operation": str(case.work), "reason": "protocol"})
        case.add_evidence("desktop-observation", value if value is not None else {"valid": False})
        case.check("display-result-valid", valid)
        if value["status"] == "blocked":
            case.cleanup = value["cleanup"]
            case.block("display", {"capability": "native-desktop-session", "reason": value.get("reason")})
        observed = value["observations"]
        window = observed.get("window", {})
        images = []
        for label in labels:
            path = case.work / "display/frames" / (label + ".png")
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 4 * 1024**2:
                break
            case.add_screenshot(label, path.read_bytes())
            images.append(label)
        steps = []
        if actions:
            recorded = observed.get("features", [])
            if not isinstance(recorded, list) or recorded != actions[:len(recorded)]:
                recorded = []
            steps = [(name, recorded[:i + 1] == actions[:i + 1]) for i, name in enumerate(actions)]
            steps.append(("private-files-removed", removed))
        checks = (("display-ready", observed.get("display_ready") is True),
                  ("owned-window-visible", observed.get("pid_match") is True and window.get("visible") is True),
                  ("owned-window-responsive", observed.get("window_reply") == window
                   and window.get("completed") is True and window.get("found") is True),
                  ("software-backend-selected", observed.get("software_backend_requested") is True),
                  *(("control-" + label, label in images) for label in labels),
                  *steps,
                  ("normal-close-sent", observed.get("normal_close_sent") is True),
                  ("desktop-exit", observed.get("desktop_exit")),
                  ("display-clean", observed.get("display_clean") is True and value["cleanup"] == "clean" and not value["retained"]),
                  ("desktop-run-passed", value["status"] == "passed" and result["exit"] == 0))
        for identifier, observation in checks:
            case.check(identifier, observation)
        try:
            installed = installed_package_unchanged(state)
        except (OSError, ValueError, KeyError, TypeError):
            installed = {"bytes_match": False, "admin_owned": False}
        case.add_evidence("installed-source-final", installed)
        case.check("installed-source-unchanged", installed.get("bytes_match") is True and installed.get("admin_owned") is True)
        ready = True
    finally:
        if value is None or case.retained or value.get("cleanup") != "clean" or value.get("retained"):
            case.cleanup = "retained"
            if value is not None:
                case.retained.extend({"kind": "desktop-" + item["role"], **item, "reason": "protocol"} for item in value["retained"])
            if not case.retained:
                case.retained.append({"kind": "desktop-cleanup-unverified", "operation": str(case.work), "reason": "protocol"})
        elif case.status == "BLOCKED":
            case.cleanup = "clean"
        else:
            try:
                _, after = capture_storage(case, inputs, identity, environment, "storage-after", cleanup=True)
            except (OSError, ValueError, KeyError, TypeError):
                after = {"valid": False}
            same = after.get("valid") is True and after == before and not case.retained
            case.add_evidence("desktop-cleanup", {"storage_unchanged": same})
            case.cleanup = "clean" if same else "retained"
            if not same:
                case.retained.append({"kind": "desktop-storage-inventory", "operation": str(case.work), "reason": "protocol"})
            if ready and case.status == "PASS":
                case.check("storage-unchanged", same)
