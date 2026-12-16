"""Resolve the same operation directories on both sides of an SSH assignment."""

import os
from pathlib import Path

from .source import private_directory


def prepare_layout(roots, *needed):
    """Validate existing paths. Create only directories required before first use."""
    parents = {Path(value).parent for value in roots.values()}
    if len(parents) != 1:
        raise ValueError("the shared layout needs one output root")
    private_directory(parents.pop())
    for key, path in roots.items():
        if key in needed or Path(path).exists() or Path(path).is_symlink():
            private_directory(path)


def tool_environment_paths(roots):
    """Use the same SDKs and dependency caches for setup and subsequent native workers."""
    if "temp_root" not in roots:
        return {}
    cache = Path(roots["cache_root"])
    # An empty workspace must not hide Rust already installed by the SSH login.
    rustup = cache / "rustup"
    login = Path(os.environ.get("RUSTUP_HOME") or Path.home() / ".rustup")
    if login.is_absolute() and login != rustup and not any(rustup.glob("toolchains/*/bin/rustc")):
        if any(login.glob("toolchains/*/bin/rustc")):
            rustup = login
    return {
        "CARGO_HOME": str(cache / "cargo"),
        "RUSTUP_HOME": str(rustup),
        "UV_CACHE_DIR": str(cache / "uv"),
        "UV_PYTHON_INSTALL_DIR": str(cache / "sdks/python"),
        "GOPATH": str(cache / "go"),
        "GOCACHE": str(cache / "go-build"),
        "XDG_CACHE_HOME": str(cache / "xdg"),
        "TMPDIR": str(roots["temp_root"]),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def setup_base(site):
    return site.roots["setup_root"]


def setup_directory(roots, operation):
    return Path(roots["setup_root"]) / operation


def build_directory(roots, operation):
    return Path(roots["build_root"]) / operation


def qa_base(site):
    return site.roots["test_root"]


def qa_directory(roots, identifier):
    kind = identifier.partition("-")[0]
    if kind not in {"round", "pilot", "campaign"} or Path(identifier).name != identifier:
        raise ValueError("invalid QA archive name")
    return Path(roots["test_root"]) / (kind + "s") / identifier
