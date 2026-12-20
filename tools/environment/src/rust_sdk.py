"""Inspect the user Rust toolchain and its required components."""

from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import atomic_json
from .probes import capability, resolve_tool, tool_environment
from lurker_lab.common.checks.probes import observe


def active_toolchain(rustup, environment):
    result = subprocess.run([rustup, "show", "active-toolchain"], env=environment, capture_output=True, text=True, timeout=30)
    if result.returncode or not result.stdout.strip():
        return None
    value = result.stdout.split()[0]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]+", value):
        raise ValueError("invalid active Rust toolchain name")
    return value


def prepare(host, identity, profile, cache, journal, *, apply):
    if profile["rust"] != "rustup":
        return {}, [], []
    environment = tool_environment(host, profile)
    rustup = resolve_tool("rustup", host, environment)
    selected = active_toolchain(rustup, environment) if rustup else None
    tools, records = {}, []
    if rustup and selected:
        for name in ("cargo", "rustc", "rustfmt", "cargo-clippy"):
            result = subprocess.run([rustup, "which", "--toolchain", selected, name], env=environment,
                                    capture_output=True, text=True, timeout=30)
            path = result.stdout.strip() if result.returncode == 0 else None
            if name in ("cargo", "rustc") and name in host.tools:
                path = resolve_tool(name, host, environment)
            observed = observe(path, ["--version"], environment)
            ready = observed.get("exit") == 0
            records.append(capability("sdk." + name, {"exit": 0, "toolchain": selected}, observed, ready,
                                      "Apply setup to install the selected Rust toolchain and its components."))
            if ready:
                tools[name] = path
        tools["rustup"] = rustup
    else:
        records.append(capability("sdk.rustup", {"active_toolchain": True}, {"path": rustup, "toolchain": selected}, False,
                                  "Apply setup to initialize the login account's rustup toolchain."))
    atomic_json(Path(journal) / "rust-toolchain.json", {"schema": 1, "selected": selected, "tools": tools, "capabilities": records})
    return tools, [], records
