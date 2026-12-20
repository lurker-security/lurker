"""Provide the upstream post-quantum age fixture tools without product binaries."""

import json
from pathlib import Path
import re
import subprocess

from lurker_lab.common.downloads import extract_sdk, fetch_pinned, verify_sdk
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import metadata, version
from .sdk_steps import observe


def release_input(identity):
    raw, origin = metadata("https://api.github.com/repos/FiloSottile/age/releases/latest")
    release = json.loads(raw)
    if release["prerelease"] or release["draft"]:
        raise ValueError("age release must be stable and published")
    selected = version(release["tag_name"].removeprefix("v"))
    system = {"Linux": "linux", "Darwin": "darwin", "FreeBSD": "freebsd"}[identity.system]
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64"}[identity.arch]
    filename = f"age-v{selected}-{system}-{arch}.tar.gz"
    assets = [item for item in release["assets"] if item["name"] == filename]
    if len(assets) != 1 or not re.fullmatch(r"sha256:[a-f0-9]{64}", assets[0].get("digest") or ""):
        raise ValueError("age release has no unique digest-verified native archive")
    item = assets[0]
    url = f"https://github.com/FiloSottile/age/releases/download/v{selected}/{filename}"
    if item["browser_download_url"] != url:
        raise ValueError("unexpected upstream age distribution origin")
    return {"version": selected, "url": url, "sha256": item["digest"].removeprefix("sha256:"),
            "bytes": item["size"], "metadata": origin}


def supports_pq(path, environment):
    if not path:
        return False
    result = subprocess.run([path, "--help"], env=environment, capture_output=True, timeout=30)
    return b"-pq" in result.stdout + result.stderr


def prepare(host, identity, profile, cache, journal, *, apply):
    environment = tool_environment(host, profile)
    state = Path(cache) / "sdks/age-selected.json"
    paths = {name: resolve_tool(name, host, environment) for name in ("age", "age-keygen")}
    configured = "age" in host.tools or "age-keygen" in host.tools
    ready = bool(paths["age"]) and supports_pq(paths["age-keygen"], environment)
    if not ready and not configured and state.exists():
        prior = read_json(state)
        paths = prior["paths"]
        for name, path in paths.items():
            if not Path(path).is_file() or sha256_file(path) != prior["files"][name]:
                raise ValueError("managed age fixture executable digest mismatch")
        ready = supports_pq(paths["age-keygen"], environment)
    changes = []
    if not ready and not configured and apply and identity.system in ("Linux", "Darwin", "FreeBSD"):
        source = release_input(identity)
        step = {"id": "sdk-age", "owner": identity.uid, "source": source, "before": paths, "status": "started"}
        atomic_json(Path(journal) / "sdk-age.json", step)
        archive = fetch_pinned(source, Path(cache) / "downloads")
        parent = private_directory(Path(cache) / "sdks/age")
        destination = parent / source["version"]
        if not destination.exists():
            extract_sdk(archive, destination, root="age")
        verify_sdk(archive, destination, root="age")
        paths = {name: str(destination / name) for name in ("age", "age-keygen")}
        observations = {name: observe(path, ["--version"], environment) for name, path in paths.items()}
        ready = all(value.get("exit") == 0 for value in observations.values()) and supports_pq(paths["age-keygen"], environment)
        if not ready:
            raise RuntimeError("installed upstream age fixture tools failed their native checks")
        atomic_json(state, {"schema": 1, "source": source, "paths": paths,
                            "files": {name: value["sha256"] for name, value in observations.items()}})
        step.update(status="ready", observed=observations)
        atomic_json(Path(journal) / "sdk-age.json", step)
        changes.append(step)
    observed = {name: observe(path, ["--version"], environment) for name, path in paths.items()}
    ready = ready and all(value.get("exit") == 0 for value in observed.values())
    record = capability("sdk.age-keygen", {"advertises_pq": True, "exit": 0}, observed, ready,
                        "Install upstream age and age-keygen with post-quantum identity support.")
    return (paths if ready else {}), changes, [record]
