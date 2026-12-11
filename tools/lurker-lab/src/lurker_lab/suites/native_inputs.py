"""Recheck applied native inputs under the qualification host lock."""

import hashlib
import os
from pathlib import Path
import stat

from lurker_lab.common.records import json_bytes, read_json, sha256_file
from lurker_lab.environment.go_sdk import observe_go
from lurker_lab.environment.packages import package_adapter
from lurker_lab.environment.report_runtime import inventory as runtime_inventory
from lurker_lab.environment.report_runtime import inputs as runtime_inputs
from lurker_lab.environment.sdk_steps import observe
from .handoff import validate_handoff


ARGUMENTS = {"python": ["--version"], "git": ["--version"], "cargo": ["--version"], "rustc": ["--version"],
             "go": ["version"], "java": ["-version"], "cc": ["--version"], "c++": ["--version"],
             "cmake": ["--version"], "maven": ["--version"], "jextract": ["--version"],
             "make": ["--version"], "patch": ["--version"],
             "gpg": ["--version"], "openssl": ["version", "-a"], "age": ["--version"], "age-keygen": ["--version"],
             "readelf": ["--version"], "pkg-config": ["--version"], "uv": ["--version"]}
EXTERNAL = {"Linux": {"external-linux-filesystem": "/usr/local/libexec/lurker-fs", "external-linux-ufs2": "/usr/local/bin/fuse-ufs"},
            "FreeBSD": {"external-filesystem-guardian": "/usr/local/sbin/lklfuse-host-guardian"}}


def expected_sdk_files(value):
    result = {}
    if isinstance(value, dict):
        if isinstance(value.get("path"), str) and isinstance(value.get("sha256"), str):
            result[value["path"]] = value["sha256"]
        for child in value.values():
            result.update(expected_sdk_files(child))
    elif isinstance(value, list):
        for child in value:
            result.update(expected_sdk_files(child))
    return result


def observe_setup(handoff, host, profile, identity, roots, *, runtime_only=False):
    validate_handoff(handoff, host.id, profile["sha256"])
    if handoff["status"] != "available":
        raise ValueError("native execution requires a frozen apply receipt")
    receipt, issues = handoff["receipt"], []
    latest = Path(roots["result_root"]) / "latest-setup.json"
    try:
        info = latest.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != identity.uid or info.st_size > 32 * 1024**2:
            raise ValueError("latest setup receipt has an unsafe native identity")
        current = read_json(latest)
        if hashlib.sha256(json_bytes(current)).hexdigest() != handoff["sha256"]:
            issues.append({"id": "setup.receipt", "problem": "applied receipt changed since planning"})
    except (OSError, ValueError):
        issues.append({"id": "setup.receipt", "problem": "applied receipt is unavailable or invalid"})
    if receipt["identity"] != identity.record():
        issues.append({"id": "setup.identity", "problem": "native boot, machine, login or OS identity changed"})
    environment = dict(receipt["environment"]) | {"HOME": identity.home, "PYTHONDONTWRITEBYTECODE": "1"}
    adapter = package_adapter(profile["manager"], identity.sudo, receipt['dependency_lock']['packages'])
    packages = {}
    for name, expected in sorted(receipt["dependency_lock"]["packages"].items()):
        observed = adapter.installed(name)
        packages[name] = observed
        if observed != expected and not runtime_only:
            issues.append({"id": "package." + name, "expected": expected, "observed": observed})
    if "cohort" in receipt["dependency_lock"] and not runtime_only:
        from lurker_lab.environment.arch_packages import inventory as installed_inventory
        cohort = installed_inventory()
        if cohort != receipt["dependency_lock"]["cohort"]["accepted"]:
            issues.append({"id": "packages.native-cohort", "problem": "native package cohort changed"})
    selected = dict(receipt["toolchains"]["tools"])
    for capability in receipt["capabilities"]:
        if capability["id"].startswith("tool.") and isinstance(capability.get("observed", {}).get("path"), str):
            selected.setdefault(capability["id"][5:], capability["observed"]["path"])
    locked = expected_sdk_files(receipt["toolchains"].get("capabilities", []))
    tools = []
    ready = {}
    for name, arguments in sorted(ARGUMENTS.items()):
        path = selected.get(name)
        if not path:
            ready[name] = False
            continue
        observed = observe(path, arguments, environment)
        usable = observed.get("exit") == 0 and "sha256" in observed
        ready[name] = usable
        if usable:
            tools.append({"name": name, "path": path, "version": observed["version"] or "version not reported", "sha256": observed["sha256"]})
            if path in locked and observed["sha256"] != locked[path]:
                ready[name] = False
                if not runtime_only:
                    issues.append({"id": "sdk." + name, "problem": "selected executable bytes changed"})
        elif path in locked and not runtime_only:
            issues.append({"id": "sdk." + name, "problem": "selected executable is unavailable"})
    for name, path in EXTERNAL.get(identity.system, {}).items():
        if Path(path).is_file():
            tools.append({"name": name, "path": path, "version": "version not reported", "sha256": sha256_file(path)})
    runtime = receipt.get("prerequisites", {}).get("report-runtime")
    try:
        if runtime is None or runtime_inventory(runtime["site"]) != runtime["files"]:
            raise ValueError("report dependency files changed")
    except (OSError, ValueError, KeyError):
        issues.append({"id": "report.runtime", "problem": "private report dependency files are unavailable or changed"})
    build_runtimes = {}
    if identity.system == "Darwin" and not runtime_only:
        packaging = receipt.get("prerequisites", {}).get("macos-dmg-runtime")
        if packaging is not None:
            try:
                python = next(tool for tool in tools if tool["name"] == "python")
                if (packaging["python"] != selected.get("python") or packaging["context"]["python"]["sha256"] != python["sha256"]
                        or packaging["context"]["inputs"] != runtime_inputs("macos-dmg")
                        or runtime_inventory(packaging["site"]) != packaging["files"]):
                    raise ValueError("macOS DMG build runtime changed")
                build_runtimes["macos-dmg"] = packaging
            except (OSError, ValueError, KeyError, TypeError, StopIteration):
                issues.append({"id": "build.macos-dmg-runtime", "problem": "private DMG dependency files or native Python are unavailable or changed"})
    capabilities = list(receipt["capabilities"])
    if host.id == "fedora" and not runtime_only:
        for index, record in enumerate(capabilities):
            if record["id"] == "sdk.go-runtime-license" and record["status"] == "ready":
                previous = record["observed"]
                actual = observe_go(selected.get("go"), environment, host.id)
                directory = (actual.get("native_notices") or {}).get("directory")
                if (not actual.get("runtime_license") or actual["runtime_license"] != previous.get("runtime_license")
                        or actual.get("native_notices") != previous.get("native_notices")
                        or directory != environment.get("LURKER_GO_LICENSE_DIR")):
                    capabilities[index] = record | {
                        "status": "blocked", "observed": actual,
                        "action": "Apply setup to verify the selected Fedora Go compiler and its runtime notices.",
                    }
    return {"schema": 1, "ready": not issues, "issues": issues, "packages": packages,
            "tools": tools, "selected": selected, "tool_ready": ready, "environment": environment,
            "capabilities": capabilities, "report_runtime": runtime, "build_runtimes": build_runtimes}
