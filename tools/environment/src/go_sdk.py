"""Select a native Go compiler or an exact verified SDK for the build."""

from pathlib import Path
import re
from subprocess import SubprocessError

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.downloads import extract_sdk, fetch_pinned, verify_sdk
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from . import fedora_go
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import at_least, go_input
from .sdk_steps import observe


LICENSE_SDKS = {"fedora", "gentoo"}
GO_MINIMUM = inputs("folders")["gocryptfs"]["go_minimum"]


def suitable(record):
    match = re.search(r"\bgo(\d+[.]\d+(?:[.]\d+)?)(?:-X:[a-z0-9,]+)?(?=\s|$)", record.get("version", ""))
    return record.get("exit") == 0 and bool(match) and at_least(match[1], GO_MINIMUM)


def runtime_license(directory):
    directory = Path(directory)
    if not directory.is_absolute():
        return None
    for name in ("LICENSE", "LICENSE.txt", "copyright"):
        path = directory / name
        try:
            if path.is_file() and 0 < path.stat().st_size <= 1024**2:
                return {"path": str(path), "sha256": sha256_file(path)}
        except OSError:
            continue
    return None


def observe_go(path, environment, host_id):
    record = observe(path, ["version"], environment)
    if host_id not in LICENSE_SDKS or not suitable(record):
        return record
    override = environment.get("LURKER_GO_LICENSE_DIR") if host_id == "gentoo" else None
    if override:
        return record | {"license_override": override, "runtime_license": runtime_license(override)}
    root = observe(path, ["env", "GOROOT"], environment)
    goroot = root.get("version") if root.get("exit") == 0 else None
    if host_id == "fedora" and goroot == str(fedora_go.GOROOT):
        try:
            notices = fedora_go.native_notices(path, goroot)
        except (OSError, RuntimeError, ValueError, SubprocessError) as error:
            return record | {"goroot": goroot, "runtime_license": None, "runtime_license_problem": str(error)}
        return record | {"goroot": goroot, "runtime_license": notices["files"]["LICENSE"], "native_notices": notices}
    license_file = runtime_license(goroot) if goroot and "\n" not in goroot else None
    return record | {"goroot": goroot, "runtime_license": license_file}


def usable(record, require_license):
    return suitable(record) and (not require_license or record.get("runtime_license") is not None)


def prepare(host, identity, profile, cache, journal, *, apply):
    engines = profile.get("directory_engines", ["gocryptfs", "cryfs", "cryptomator"])
    if "gocryptfs" not in engines:
        return {}, [], []
    environment = tool_environment(host, profile)
    require_license = host.id in LICENSE_SDKS
    configured = "go" in host.tools or (host.id == "gentoo" and bool(environment.get("LURKER_GO_LICENSE_DIR")))
    selected = Path(cache) / "sdks/go-selected.json"
    prior = read_json(selected) if selected.exists() else None
    path = resolve_tool("go", host, environment)
    before = observe_go(path, environment, host.id)
    if not configured and not usable(before, require_license) and prior and suitable(prior):
        path = prior["path"]
        if not Path(path).is_file() or sha256_file(path) != prior["sha256"]:
            raise ValueError("managed Go compiler digest mismatch")
        before = observe_go(path, environment, host.id)
        if require_license and prior.get("runtime_license") and before.get("runtime_license") != prior["runtime_license"]:
            raise ValueError("managed Go runtime license digest or path mismatch")
    changes = []
    if not usable(before, require_license) and apply and not configured:
        source = go_input(identity)
        if not at_least(source["version"], GO_MINIMUM):
            raise ValueError("vendor Go release is below the project requirement")
        step = {"id": "sdk-go", "owner": identity.uid, "before": before, "source": source, "status": "started"}
        atomic_json(Path(journal) / "sdk-go.json", step)
        archive = fetch_pinned(source, Path(cache) / "downloads")
        parent = private_directory(Path(cache) / "sdks/go")
        destination = parent / source["version"]
        if not destination.exists():
            extract_sdk(archive, destination)
        verify_sdk(archive, destination)
        path = str(destination / "bin/go")
        after = observe_go(path, environment, host.id)
        if not usable(after, require_license):
            raise RuntimeError("installed Go SDK failed its native version or runtime license check")
        if require_license and Path(after["goroot"]).resolve() != destination.resolve():
            raise RuntimeError("installed Go compiler did not select its verified SDK root")
        atomic_json(selected, after | {"source": source})
        step.update(status="ready", observed=after)
        atomic_json(Path(journal) / "sdk-go.json", step)
        changes.append(step)
    actual = observe_go(path, environment, host.id)
    ready = suitable(actual)
    record = capability("sdk.go", {"minimum_version": GO_MINIMUM, "exit": 0}, actual, ready,
                        f"Install Go {GO_MINIMUM} or later, or configure its exact executable path.")
    records = [record]
    if require_license:
        action = ("Restore the matching Fedora Go compiler and notice RPMs, or select a complete Go SDK."
                  if host.id == "fedora"
                  else "Select a Go SDK with its runtime license, supply the matching notice directory, or apply setup.")
        records.append(capability(
            "sdk.go-runtime-license", {"compiler_license_present": True}, actual,
            actual.get("runtime_license") is not None, action))
    return ({"go": path} if ready else {}), changes, records
