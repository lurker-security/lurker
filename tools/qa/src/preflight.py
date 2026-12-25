"""Check current host requirements under the test lock. Never provision a host."""

from dataclasses import replace
import os
from pathlib import Path
import shutil

from lurker_lab.common.layout import tool_environment_paths
from lurker_lab.common.commands import check_worker_environment
from lurker_lab.common.checks.probes import capability, observe, resolve_tool, tool_search_path
from lurker_lab.suites.planning.host_capabilities import native_capabilities


def worker_environment(environment, temporary, job, *, build=False):
    """Use the same inputs for preflight, execution and reboot."""
    if not isinstance(environment, dict):
        raise ValueError("Expected a worker environment")
    result = environment | {"TMPDIR": temporary["path"] if temporary else str(job / "temporary-unavailable")}
    if build:
        result["CARGO_TARGET_DIR"] = str(job / "cargo-target")
    check_worker_environment(result, build=build)
    return result


def file_tools(host, tools, cache):
    """Find native file providers directly, without relying on a setup receipt."""
    selected = {}
    for name in sorted(tools & {"gpg", "openssl"} - host.tools.keys()):
        matches = [path for path in cache.glob(f"{name}/*/bin/{name}")
                   if path.is_file() and os.access(path, os.X_OK)]
        if len(matches) == 1:
            selected[name] = str(matches[0])
        elif name == "openssl" and host.id == "openbsd":
            for command in ("eopenssl40", "eopenssl", "eopenssl35"):
                path = shutil.which(command, path="/usr/local/bin")
                if path:
                    selected[name] = path
                    break
    return selected


def observe_inputs(host, profile, identity, roots, owner, journal, python, tools, required, building):
    if profile is not None:
        raise ValueError("package QA cannot use a source profile")
    if building or tools - {"python", "cc", "age", "age-keygen", "gpg", "openssl"}:
        raise ValueError("package QA cannot request build tools")
    cache = Path(roots["cache_root"]) / "sdks"
    configured = {name: path for name, path in host.tools.items() if name in tools}
    host = replace(host, tools=configured | file_tools(host, tools, cache) | {"python": python})
    search = []
    if tools & {"age", "age-keygen"} or "file.age-pq" in required:
        search.extend(str(path) for path in sorted(cache.glob("age/*"), reverse=True) if path.is_dir())
    search.extend(str(Path(path).parent) for path in host.tools.values())
    if "temp_root" in roots:
        search.append(str(Path(roots["temp_root"]).parent / "tools/bin"))
    search.append(str(Path(identity.home) / ".local/bin"))
    environment = {"HOME": identity.home, "PYTHONDONTWRITEBYTECODE": "1",
                   "PATH": tool_search_path(search)}
    managed = tool_environment_paths(roots)
    if managed:
        environment.update({key: managed[key] for key in ("TMPDIR", "XDG_CACHE_HOME")})
    probes = environment | {"LC_ALL": "C"}
    selected, ready, inventory, records = {}, {}, [], []
    for name in sorted({"python"} | tools):
        path = resolve_tool(name, host, probes)
        actual = observe(path, ["version", "-a"] if name == "openssl" else ["--version"], probes)
        ready[name] = actual.get("exit") == 0 and bool(actual.get("sha256"))
        if not ready[name]:
            records.append(capability("tool." + name, {"exit": 0}, actual, False))
            continue
        selected[name] = path
        inventory.append({"name": name, "path": path, "sha256": actual["sha256"],
                          "version": actual["version"] or "version not reported"})

    aliases = Path(journal) / "bin"
    aliases.mkdir(mode=0o700)
    for name, path in selected.items():
        command = "python3" if name == "python" else name
        if Path(path).name != command or name in host.tools:
            (aliases / command).symlink_to(path)
    environment["PATH"] = os.pathsep.join([str(aliases), environment["PATH"]])
    host = replace(host, tools=host.tools | selected)
    records.extend(native_capabilities(host, identity, owner, probes, journal, required))
    return {"schema": 1, "identity": identity.record(), "ready": True, "issues": [],
            "tools": inventory, "selected": selected, "tool_ready": ready, "environment": environment,
            "capabilities": records, "build_runtimes": {}}
