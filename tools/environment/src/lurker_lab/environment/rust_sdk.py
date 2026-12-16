"""Initialize missing user Rust infrastructure and required native components."""

from pathlib import Path
import re
import shutil
import subprocess

from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_json
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import rust_input
from .sdk_steps import command, observe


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
    changes = []
    if not rustup and apply and "rustup" not in host.tools:
        source = rust_input(identity)
        native = shutil.which("rustup-init", path=environment["PATH"])
        if native:
            source["native_installer"] = observe(native, ["--version"], environment)
        else:
            native = str(fetch_pinned(source["installer"], Path(cache) / "downloads"))
            Path(native).chmod(0o700)
        changes.append(command("sdk-rustup", ["rustup-init", "-y", "--no-modify-path", "--profile", "minimal",
                                                "--default-toolchain", source["version"]],
                               environment, journal, source=source, executable=native))
        cargo_home = Path(environment.get("CARGO_HOME", str(Path.home() / ".cargo")))
        rustup = str(cargo_home / "bin/rustup")
    selected = active_toolchain(rustup, environment) if rustup else None
    if rustup and not selected and apply:
        source = rust_input(identity)
        changes.append(command("sdk-rust-toolchain", [rustup, "toolchain", "install", source["version"], "--profile", "minimal"],
                               environment, journal, source=source))
        changes.append(command("sdk-rust-default", [rustup, "default", source["version"]], environment, journal))
        selected = active_toolchain(rustup, environment)
    tools, records = {}, []
    if rustup and selected:
        listing = subprocess.run([rustup, "component", "list", "--installed", "--toolchain", selected],
                                 env=environment, capture_output=True, text=True, check=True, timeout=30)
        installed = listing.stdout.splitlines()
        missing = [name for name in ("rustfmt", "clippy") if not any(value.startswith(name + "-") for value in installed)]
        if missing and apply:
            changes.append(command("sdk-rust-components", [rustup, "component", "add", *missing, "--toolchain", selected],
                                   environment, journal, source={"toolchain": selected}))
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
    return tools, changes, records
