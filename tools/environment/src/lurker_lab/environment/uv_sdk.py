"""Use the login account's uv. Bootstrap Python is already selected."""

from pathlib import Path

from lurker_lab.common.downloads import fetch_pinned
from .probes import capability, resolve_tool, tool_environment
from .sdk_inputs import uv_input
from .sdk_steps import command, observe


def prepare(host, identity, profile, cache, journal, *, apply):
    if identity.system not in ("Linux", "Darwin"):
        return {}, [], []
    environment = tool_environment(host, profile)
    path = resolve_tool("uv", host, environment)
    changes = []
    if apply and not path and "uv" not in host.tools and host.id in ("debian", "ubuntu"):
        source = uv_input()
        installer = fetch_pinned(source, Path(cache) / "downloads")
        environment.update(UV_INSTALL_DIR=str(Path.home() / ".local/bin"), UV_NO_MODIFY_PATH="1")
        changes.append(command("sdk-uv", ["/bin/sh", installer], environment, journal, source=source))
        path = resolve_tool("uv", host, environment)
    observed = observe(path, ["--version"], environment)
    ready = observed.get("exit") == 0
    record = capability("sdk.uv", {"exit": 0}, observed, ready, "Install or configure uv for the login account.")
    return ({"uv": path} if ready else {}), changes, [record]
