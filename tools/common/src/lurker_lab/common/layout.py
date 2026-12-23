"""Resolve the same operation directories on both sides of an SSH assignment."""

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
    """Keep downloads and scratch files in the workspace. Use the login's toolchains."""
    if "temp_root" not in roots:
        return {}
    cache = Path(roots["cache_root"])
    tools = Path(roots["temp_root"]).parent / "tools"
    return {
        "UV_CACHE_DIR": str(cache / "uv"),
        "UV_PYTHON_INSTALL_DIR": str(tools / "python"),
        "UV_TOOL_DIR": str(tools),
        "UV_TOOL_BIN_DIR": str(tools / "bin"),
        "CARGO_HOME": str(cache / "cargo"),
        "HOMEBREW_CACHE": str(cache / "homebrew"),
        "HOMEBREW_LOGS": str(Path(roots.get("result_root", cache.parent / "results")) / "homebrew"),
        "MAVEN_OPTS": "-Dmaven.repo.local=" + str(cache / "maven"),
        "GOPATH": str(cache / "go"),
        "GOCACHE": str(cache / "go-build"),
        "XDG_CACHE_HOME": str(cache / "xdg"),
        "TMPDIR": str(roots["temp_root"]),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def use_build_defaults():
    """Give direct builds the same defaults without replacing managed job paths."""
    import os
    from . import scratch

    workspace = scratch.BASE / "workspace"
    defaults = tool_environment_paths({"temp_root": workspace / "tmp", "cache_root": workspace / "cache"})
    os.environ["TMPDIR"] = str(scratch.scratch_root())
    maven = os.environ.get("MAVEN_OPTS", "")
    if "-Dmaven.repo.local=" not in maven:
        os.environ["MAVEN_OPTS"] = (maven + " " + defaults["MAVEN_OPTS"]).strip()
    for name, value in defaults.items():
        os.environ.setdefault(name, value)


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
