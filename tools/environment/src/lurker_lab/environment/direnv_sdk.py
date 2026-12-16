"""Provide upstream direnv where the selected native repository has no package."""

import json
from pathlib import Path
import re

from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import metadata, version
from .sdk_steps import observe


def release_input():
    raw, origin = metadata("https://api.github.com/repos/direnv/direnv/releases/latest")
    release = json.loads(raw)
    if release["prerelease"] or release["draft"]:
        raise ValueError("direnv release must be stable and published")
    selected = version(release["tag_name"].removeprefix("v"))
    assets = [item for item in release["assets"] if item["name"] == "direnv.linux-amd64"]
    if len(assets) != 1 or not re.fullmatch(r"sha256:[a-f0-9]{64}", assets[0].get("digest", "")):
        raise ValueError("direnv release has no unique digest-verified native executable")
    item = assets[0]
    expected = f"https://github.com/direnv/direnv/releases/download/v{selected}/direnv.linux-amd64"
    if item["browser_download_url"] != expected:
        raise ValueError("unexpected direnv release origin")
    return {"version": selected, "url": expected, "sha256": item["digest"].removeprefix("sha256:"),
            "bytes": item["size"], "metadata": origin}


def prepare(host, identity, profile, cache, journal, *, apply):
    if host.id != "gentoo":
        return {}, [], []
    environment = tool_environment(host, profile)
    state = Path(cache) / "sdks/direnv-selected.json"
    prior = read_json(state) if state.exists() else None
    path = resolve_tool("direnv", host, environment)
    if not path and prior:
        path = prior["path"]
        if not Path(path).is_file() or sha256_file(path) != prior["sha256"]:
            raise ValueError("managed direnv executable digest mismatch")
    changes = []
    if not path and apply:
        source = release_input()
        step = {"id": "sdk-direnv", "owner": identity.uid, "source": source, "before": None, "status": "started"}
        atomic_json(Path(journal) / "sdk-direnv.json", step)
        download = fetch_pinned(source, Path(cache) / "downloads")
        directory = private_directory(Path(cache) / "sdks/direnv" / source["version"])
        target = directory / "direnv"
        if target.exists() or target.is_symlink():
            if target.is_symlink() or not target.is_file() or sha256_file(target) != source["sha256"]:
                raise ValueError("unreconciled direnv installation")
        else:
            atomic_bytes(target, download.read_bytes())
            target.chmod(0o755)
        path = str(target)
        after = observe(path, ["version"], environment)
        if after.get("exit") != 0 or after["sha256"] != source["sha256"]:
            raise RuntimeError("installed direnv failed its native executable check")
        atomic_json(state, after | {"source": source})
        step.update(status="ready", observed=after)
        atomic_json(Path(journal) / "sdk-direnv.json", step)
        changes.append(step)
    actual = observe(path, ["version"], environment)
    ready = actual.get("exit") == 0
    record = capability("sdk.direnv", {"exit": 0}, actual, ready, "Apply setup to install upstream direnv for this account.")
    return ({"direnv": path} if ready else {}), changes, [record]
