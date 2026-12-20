"""Recognize working alternatives to packages that supply standalone tools."""

import os
from pathlib import Path
import re

from . import age_sdk, go_sdk
from .sdk_inputs import JDK_MINIMUM
from .probes import resolve_tool, tool_environment, tool_probe


TOOLS = {
    "git": ("git", "git-base", "dev-vcs/git"),
    "python": ("python", "python3", "dev-lang/python"),
    "uv": ("uv", "dev-python/uv", "python313-uv"),
    "rustup": ("rustup", "rustup-init"),
    "go": ("go", "golang", "golang-go", "dev-lang/go"),
    "java": ("openjdk", "jdk-openjdk", "dev-java/openjdk-bin"),
    "maven": ("maven", "dev-java/maven-bin"),
    "age": ("age", "app-crypt/age"),
    "direnv": ("direnv", "app-shells/direnv"),
}


VERSIONED = {
    "python": r"python(?:@3[.]|3)\d+",
    "go": r"go\d+",
    "java": r"openjdk\d+|openjdk-\d+-jdk-headless|java-\d+-openjdk-(?:devel|jmods)|dev-java/openjdk-bin:\d+",
    "maven": r"maven\d+",
}


def alternatives(profile, installed):
    """Keep native library, header and driver requirements independent of PATH."""
    host = profile.get("probe_host")
    if not host:
        return {}
    environment = tool_environment(host, profile) | {"GOTOOLCHAIN": "local", "RUSTUP_AUTO_INSTALL": "0"}
    missing = {name for name, version in installed.items() if not version}
    found = {}
    for tool, names in TOOLS.items():
        targets = missing.intersection(names)
        if tool in VERSIONED:
            targets.update(name for name in missing if re.fullmatch(VERSIONED[tool], name))
        if not targets:
            continue
        args = {"go": ["version"], "java": ["-version"]}.get(tool, ["--version"])
        result = tool_probe(tool, host, environment, args, minimum=JDK_MINIMUM if tool == "java" else None)
        observed = result["observed"]
        if result["status"] != "ready":
            continue
        if tool == "go" and not go_sdk.suitable(observed):
            continue
        if tool == "python":
            # These native settings helpers use a protected system interpreter.
            if host.id in ("freebsd", "netbsd", "openbsd"):
                continue
            version = re.match(r"Python 3[.](\d+)", observed["version"])
            if not version or int(version[1]) < 11:
                continue
        if tool == "java":
            home = Path(observed.get("java_home") or ".")
            if not home.is_absolute() or not all(os.access(home / "bin" / name, os.X_OK) for name in ("javac", "jlink")):
                continue
            if not (home / "jmods/java.base.jmod").is_file():
                continue
        if tool == "age" and not age_sdk.supports_pq(resolve_tool("age-keygen", host, environment), environment):
            continue
        for name in sorted(targets):
            found[name] = observed
    for name in sorted(name for name in missing if re.fullmatch(r"py3[0-9]+-sqlite3", name)):
        result = tool_probe("python", host, environment, ["-I", "-B", "-c", "import sqlite3;print(sqlite3.sqlite_version)"])
        if result["status"] == "ready":
            found[name] = result["observed"]
    return found
