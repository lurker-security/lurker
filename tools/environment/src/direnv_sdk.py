"""Provide upstream direnv when the native package lacks JSON authorization status."""

import json
from pathlib import Path
import re

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import at_least, metadata, version
from .sdk_steps import observe


DIRENV_MINIMUM = inputs("setup")["direnv"]["minimum"]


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


def supports_status(record):
    match = re.fullmatch(r"\d+[.]\d+[.]\d+", record.get("version", ""))
    return record.get("exit") == 0 and bool(match) and at_least(match[0], DIRENV_MINIMUM)


def prepare(host, identity, profile, cache, journal, *, apply):
    if host.id not in ("debian", "gentoo", "dragonflybsd"):
        return {}, [], []
    environment = tool_environment(host, profile)
    state = Path(cache) / "sdks/direnv-selected.json"
    prior = read_json(state) if state.exists() else None
    path = resolve_tool("direnv", host, environment)
    configured = "direnv" in host.tools
    actual = observe(path, ["version"], environment)
    if not configured and not supports_status(actual) and prior:
        path = prior["path"]
        if not Path(path).is_file() or sha256_file(path) != prior["sha256"]:
            raise ValueError("managed direnv executable digest mismatch")
        actual = observe(path, ["version"], environment)
    changes = []
    if apply and host.id != "dragonflybsd" and not configured and not supports_status(actual):
        source = release_input()
        step = {"id": "sdk-direnv", "owner": identity.uid, "source": source, "before": actual, "status": "started"}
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
        actual = observe(path, ["version"], environment)
        if not supports_status(actual) or actual["sha256"] != source["sha256"]:
            raise RuntimeError("installed direnv failed its native executable check")
        atomic_json(state, actual | {"source": source})
        step.update(status="ready", observed=actual)
        atomic_json(Path(journal) / "sdk-direnv.json", step)
        changes.append(step)
    ready = supports_status(actual)
    record = capability("sdk.direnv", {"minimum_version": DIRENV_MINIMUM, "exit": 0}, actual, ready,
                        f"Select direnv {DIRENV_MINIMUM} or later, or apply setup without an explicit override.")
    return ({"direnv": path} if ready else {}), changes, [record]
