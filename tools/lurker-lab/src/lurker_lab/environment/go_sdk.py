"""Install an exact verified Go SDK when the native compiler is too old."""

from pathlib import Path
import re

from lurker_lab.common.downloads import extract_sdk, fetch_pinned, verify_sdk
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import go_input
from .sdk_steps import observe


def suitable(record):
    match = re.search(r"\bgo(\d+)[.](\d+)(?:[.]\d+)?\b", record.get("version", ""))
    return record.get("exit") == 0 and bool(match) and (int(match[1]), int(match[2])) >= (1, 26)


def prepare(host, identity, profile, cache, journal, *, apply):
    engines = profile.get("directory_engines", ["gocryptfs", "cryfs", "cryptomator"])
    if "gocryptfs" not in engines:
        return {}, [], []
    environment = tool_environment(host, profile)
    selected = Path(cache) / "sdks/go-selected.json"
    prior = read_json(selected) if selected.exists() else None
    path = resolve_tool("go", host, environment)
    before = observe(path, ["version"], environment)
    if "go" not in host.tools and not suitable(before) and prior:
        path = prior["path"]
        if not Path(path).is_file() or sha256_file(path) != prior["sha256"]:
            raise ValueError("managed Go compiler digest mismatch")
        before = observe(path, ["version"], environment)
    changes = []
    if not suitable(before) and apply and "go" not in host.tools:
        source = go_input(identity)
        if tuple(map(int, source["version"].split(".")[:2])) < (1, 26):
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
        after = observe(path, ["version"], environment)
        if not suitable(after):
            raise RuntimeError("installed Go compiler failed its native version check")
        atomic_json(selected, after | {"source": source})
        step.update(status="ready", observed=after)
        atomic_json(Path(journal) / "sdk-go.json", step)
        changes.append(step)
    actual = observe(path, ["version"], environment)
    ready = suitable(actual)
    record = capability("sdk.go", {"minimum_version": "1.26", "exit": 0}, actual, ready,
                        "Install Go 1.26 or later, or configure its exact executable path.")
    return ({"go": path} if ready else {}), changes, [record]
