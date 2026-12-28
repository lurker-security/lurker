"""Inspect the selected toolchains and record the resolved executables."""

from dataclasses import replace
from pathlib import Path

from lurker_env.common.records import atomic_json

from . import go_sdk, java_sdk, rust_sdk
from .probes import resolve_tool, tool_environment


def inspect(host, profile, journal):
    capabilities = []
    for paths, records in (rust_sdk.inspect(host, profile, journal),
                           go_sdk.inspect(host, profile),
                           java_sdk.inspect(host, profile, journal)):
        host = replace(host, tools=host.tools | paths)
        capabilities.extend(records)
    # Resolve before adding the alias directory so Apply replaces any
    # managed links to previously provisioned private PQ tools.
    environment = tool_environment(host, profile)
    installed = {name: path for name in ("gpg", "openssl")
                 if name not in host.tools and (path := resolve_tool(name, host, environment))}
    host = replace(host, tools=host.tools | installed)
    record = {"schema": 1, "tools": host.tools, "capabilities": capabilities}
    atomic_json(Path(journal) / "toolchain-lock.json", record)
    return host, capabilities, record
