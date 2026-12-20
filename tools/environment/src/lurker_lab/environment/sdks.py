"""Prepare shared user SDKs before native build capability checks."""

from dataclasses import replace
from pathlib import Path

from lurker_lab.common.records import atomic_json
from . import age_sdk, direnv_sdk, dragonfly_sdk, go_sdk, java_sdk, rust_sdk, uv_sdk
from .probes import resolve_tool, tool_environment


def prepare(host, identity, profile, cache, journal, *, apply, select_python):
    changes, capabilities = [], []
    for module in (uv_sdk, rust_sdk, go_sdk, java_sdk, dragonfly_sdk, direnv_sdk, age_sdk):
        options = {"apply": apply}
        if module is uv_sdk:
            options["select_python"] = select_python
        paths, steps, records = module.prepare(host, identity, profile, cache, journal, **options)
        host = replace(host, tools=host.tools | paths)
        changes.extend(steps)
        capabilities.extend(records)
    # Resolve before adding the alias directory so Apply replaces any
    # managed links to previously provisioned private PQ tools.
    environment = tool_environment(host, profile)
    installed = {name: path for name in ("gpg", "openssl")
                 if name not in host.tools and (path := resolve_tool(name, host, environment))}
    host = replace(host, tools=host.tools | installed)
    record = {"schema": 1, "tools": host.tools, "capabilities": capabilities}
    atomic_json(Path(journal) / "toolchain-lock.json", record)
    return host, changes, capabilities, record
