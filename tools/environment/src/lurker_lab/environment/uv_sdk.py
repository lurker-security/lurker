"""Use the login account's uv infrastructure for stable Python on Linux/macOS."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import uv_input
from .sdk_steps import command, observe


def install_uv(source, cache):
    archive = fetch_pinned(source, Path(cache) / "downloads")
    parent = private_directory(Path(cache) / "sdks/uv")
    destination = parent / source["version"]
    if destination.exists() or destination.is_symlink():
        private_directory(destination)
        prior = read_json(destination / "source.json")
        if any(prior.get(name) != source.get(name) for name in ("version", "url", "sha256", "bytes")):
            raise ValueError("existing uv SDK has different source inputs")
        with zipfile.ZipFile(archive) as wheel:
            for name in ("uv", "uvx"):
                path = destination / name
                matches = [item for item in wheel.infolist() if item.filename.endswith(".data/scripts/" + name)]
                if (len(matches) != 1 or path.is_symlink() or not path.is_file()
                        or sha256_file(path) != hashlib.sha256(wheel.read(matches[0])).hexdigest()):
                    raise ValueError("existing uv SDK executable differs from its verified wheel")
        return str(destination / "uv")
    with tempfile.TemporaryDirectory(prefix=".uv-", dir=parent) as temporary:
        temporary = Path(temporary)
        with zipfile.ZipFile(archive) as wheel:
            for name in ("uv", "uvx"):
                matches = [item for item in wheel.infolist() if item.filename.endswith(".data/scripts/" + name)]
                if len(matches) != 1 or matches[0].file_size > 256 * 1024**2:
                    raise ValueError("uv wheel has no unique bounded native executable")
                path = temporary / name
                path.write_bytes(wheel.read(matches[0]))
                path.chmod(0o755)
        atomic_json(temporary / "source.json", source)
        os.rename(temporary, destination)
    return str(destination / "uv")


def prepare(host, identity, profile, cache, journal, *, apply, select_python):
    if identity.system not in ("Linux", "Darwin", "FreeBSD"):
        return {}, [], []
    environment = tool_environment(host, profile)
    selected = Path(cache) / "sdks/uv-selected.json"
    prior = read_json(selected) if selected.exists() else None
    path = resolve_tool("uv", host, environment)
    if not path and prior and "uv" not in host.tools:
        path = prior["path"]
        if not Path(path).is_file() or sha256_file(path) != prior["sha256"]:
            path = None
    before = observe(path, ["--version"], environment)
    changes = []
    if before.get("exit") != 0 and apply and "uv" not in host.tools and identity.system in ("Linux", "Darwin"):
        source = uv_input(identity)
        step = {"id": "sdk-uv", "owner": identity.uid, "before": before, "source": source, "status": "started"}
        atomic_json(Path(journal) / "sdk-uv.json", step)
        path = install_uv(source, cache)
        after = observe(path, ["--version"], environment)
        if after.get("exit") != 0:
            raise RuntimeError("installed uv executable failed its native version check")
        private_directory(selected.parent)
        atomic_json(selected, after | {"source": source})
        step.update(status="ready", observed=after)
        atomic_json(Path(journal) / "sdk-uv.json", step)
        changes.append(step)
    observed = observe(path, ["--version"], environment)
    ready = observed.get("exit") == 0
    records = [capability("sdk.uv", {"exit": 0}, observed, ready, "Install or configure uv for the login account.")]
    tools = {"uv": path} if ready else {}
    # Bootstrap already prefers a working uv interpreter, then accepts native Python.
    if host.tools.get("python") or not ready or not select_python or identity.system == "FreeBSD":
        return tools, changes, records
    args = [path, "python", "find", "--offline", "--managed-python", "--no-python-downloads", "--no-project", "--no-config", ">=3.11,<4"]
    found = subprocess.run(args, env=environment, capture_output=True, text=True, timeout=30)
    python = found.stdout.strip() if found.returncode == 0 else None
    if not python and apply:
        listing = subprocess.run([path, "python", "list", "--only-downloads", "--output-format", "json", "--no-config"],
                                 env=environment, capture_output=True, check=True, timeout=30)
        values = [item for item in json.loads(listing.stdout) if item["implementation"] == "cpython"
                  and item["variant"] == "default" and re.fullmatch(r"\d+[.]\d+[.]\d+", item["version"])]
        if not values:
            raise ValueError("uv has no stable native CPython distribution")
        source = max(values, key=lambda item: tuple(map(int, item["version"].split("."))))
        source = source | {"uv_sha256": observed["sha256"], "catalog_sha256": hashlib.sha256(listing.stdout).hexdigest()}
        step = command("sdk-python", [path, "python", "install", "--no-bin", "--no-config", source["key"]],
                       environment, journal, source=source)
        changes.append(step)
        found = subprocess.run(args, env=environment, capture_output=True, check=True, text=True, timeout=30)
        python = found.stdout.strip()
    observed_python = observe(python, ["--version"], environment)
    ready = observed_python.get("exit") == 0
    records.append(capability("sdk.python", {"managed": True, "exit": 0}, observed_python, ready,
                              "Apply setup to install stable Python through uv."))
    if ready:
        tools["python"] = python
    return tools, changes, records
