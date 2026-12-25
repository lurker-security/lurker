"""Prepare only a Build job's private paths and verify its frozen source."""

import os
from pathlib import Path
import shutil

from lurker_lab.common.layout import tool_environment_paths
from lurker_lab.common.capacity import GIB, MIB, allocation_capacity
from lurker_lab.common.commands import check_worker_environment
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.source import checkout_source, private_directory
from lurker_lab.common.validation import evidence_path
from .prerequisites import check
from .source_check import BuildInputs
from .stage import BuildStopped


def check_space(job, roots, temporary, environment, stage, report):
    if stage == "checkout":
        allocations = {"source": (roots["source_root"], GIB), "logs": (job, 128 * MIB)}
    elif stage in {"B01", "B02", "R05"}:
        allocations = {"target": (job, 8 * GIB), "work": (job, 256 * MIB), "logs": (job, 64 * MIB),
                       "cargo": (environment["CARGO_HOME"], GIB), "temporary": (temporary, 64 * MIB)}
    elif stage == "B03":
        allocations = {"work": (job, 512 * MIB), "logs": (job, 128 * MIB), "temporary": (temporary, 256 * MIB)}
    elif stage == "Y03":
        allocations = {"work": (job, GIB), "temporary": (temporary, 64 * MIB)}
    elif stage == "B04":
        allocations = {"target": (job, 4 * GIB), "work": (job, GIB), "logs": (job, 512 * MIB),
                       "cargo": (environment["CARGO_HOME"], GIB), "cache": (roots["cache_root"], 6 * GIB),
                       "temporary": (temporary, GIB)}
    elif stage == "B05":
        allocations = {"work": (job, 2 * GIB), "logs": (job, 256 * MIB), "temporary": (temporary, 256 * MIB)}
    else:
        raise ValueError("unknown Build allocation")
    measured = allocation_capacity(allocations)
    report.setdefault("capacity", {})[stage] = measured
    if not measured["ready"]:
        problems = []
        for group in measured["filesystems"].values():
            if not group["ready"]:
                path = allocations[group["paths"][0]][0]
                problems.append(f"{path} needs {group['required_bytes']} bytes, {group['free_bytes']} available")
        problems.extend(f"{row['path']} capacity unavailable" for row in measured["paths"].values() if "error" in row)
        raise BuildStopped("BLOCKED", f"Insufficient or unverified storage for {stage} — " + ", ".join(problems))


def observe(job, host, identity, roots, python, temporary, report, *, profile, source=False, deadline=None):
    home = Path(identity.home)
    cache = Path(roots["cache_root"])
    configured = profile.get("tools", {}) | host.tools | {"python": python}
    # An explicit system Python or Git must not shadow other selected SDKs.
    search = [str(Path(path).parent) for path in configured.values()]
    search = [path for path in search if path not in ("/usr/bin", "/bin")]
    tools = cache.parent / "tools"
    search.extend([str(tools / "bin"), str(tools / "go/bin")])
    if os.environ.get("CARGO_HOME") and Path(os.environ["CARGO_HOME"]) != cache / "cargo":
        search.append(str(Path(os.environ["CARGO_HOME"]) / "bin"))
    search.extend([str(home / ".local/bin"), str(home / ".cargo/bin")])
    search.extend(str(home / path[2:]) if path.startswith("~/") else path for path in profile.get("tool_search", []))
    search.extend(["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin",
                   "/usr/pkg/bin", "/usr/pkg/sbin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"])
    search_path = os.pathsep.join(dict.fromkeys(search))
    if identity.system in {"OpenBSD", "FreeBSD", "NetBSD", "DragonFly", "Darwin"}:
        for name in ("make", "patch"):
            native = shutil.which("g" + name, path=search_path)
            if native:
                configured.setdefault(name, native)
    env = tool_environment_paths(roots)
    env.update(HOME=str(home), PATH=search_path, CARGO_HOME=str(cache / "cargo"),
               CARGO_TARGET_DIR=str(job / "cargo-target"), TMPDIR=str(temporary), PYTHONDONTWRITEBYTECODE="1")
    for name in ("RUSTUP_HOME", "LURKER_GO_LICENSE_DIR"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    rows = check(host, identity, configured, env, minimums=profile["minimums"], source=source, deadline=deadline)
    atomic_json(job / "prerequisites.json", rows)
    report["tools"] = {item["id"]: {key: item["observed"][key] for key in ("version", "sha256", "minimum")
                                   if key in item["observed"]} for item in rows}
    issues = [row["action"] for row in rows if row["status"] != "ready"]
    if source:
        issues = [row["action"] for row in rows if row["status"] != "ready" and row["id"] in {"tool.git", "tool.python"}]
    if issues:
        raise BuildStopped("BLOCKED", " ".join(issues))
    selected, runtimes = {}, {}
    aliases = private_directory(job / "bin")
    for row in rows:
        if row["status"] != "ready":
            continue
        value = row["observed"]
        if row["id"] == "build.macos-dmg-runtime":
            runtimes["macos-dmg"] = value
        if not row["id"].startswith("tool."):
            continue
        name = row["id"][5:]
        selected[name] = value["path"]
        if name == "java":
            env["JAVA_HOME"] = value["java_home"]
        if name in configured or (name == "readelf" and Path(value["path"]).name == "llvm-readelf"):
            if name in {"cargo", "rustc"} and shutil.which(name, path=search_path) == value["path"]:
                continue
            command = {"python": "python3", "maven": "mvn"}.get(name, name)
            (aliases / command).symlink_to(value["path"])
    env["PATH"] = str(aliases) + os.pathsep + search_path
    try:
        check_worker_environment(env, build=True)
    except ValueError as error:
        raise BuildStopped("BLOCKED", str(error)) from error
    return selected, env, runtimes


def checkout(job, request, roots, selected, env):
    product = request["product"]
    parent = private_directory(roots["source_root"])
    path = parent / request["operation"]
    if path.exists() or path.is_symlink():
        raise ValueError("private Build checkout already exists")
    observed = checkout_source(request["bundle"], path, product, git_path=selected["git"],
                               deadline=None if request.get("controls") else request["deadline"])
    if (observed["dirty"] or observed["commit"] != product["commit"] or observed["tree"] != product["tree"]
            or sha256_file(path / "lurker/Cargo.lock") != request["lockfile_sha256"]):
        raise ValueError("checkout differs from frozen Build request")
    for name, expected in request["dependencies"].items():
        file = path / evidence_path(name)
        if file.is_symlink() or sha256_file(file) != expected:
            raise ValueError("release input differs from the Build request: " + name)
    atomic_json(job / "checkout.json", observed)
    return BuildInputs(path, product, selected, env, request["host"]["build_jobs"],
                       Path(request["tools_path"]), request["tools_sha256"])
