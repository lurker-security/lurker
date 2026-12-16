"""Resolve the same operation directories on both sides of an SSH assignment."""

from pathlib import Path

from .source import private_directory


def prepare_layout(roots):
    """Create only the assigned directories. Legacy inventories provision them separately."""
    if "setup_root" not in roots:
        return
    parents = {Path(value).parent for value in roots.values()}
    if len(parents) != 1:
        raise ValueError("the shared layout needs one output root")
    private_directory(parents.pop())
    for path in roots.values():
        private_directory(path)


def tool_environment_paths(roots):
    """Use the same SDKs and dependency caches for setup and subsequent native workers."""
    if "temp_root" not in roots:
        return {}
    cache = Path(roots["cache_root"])
    return {
        "CARGO_HOME": str(cache / "cargo"),
        "RUSTUP_HOME": str(cache / "rustup"),
        "UV_CACHE_DIR": str(cache / "uv"),
        "UV_PYTHON_INSTALL_DIR": str(cache / "sdks/python"),
        "GOPATH": str(cache / "go"),
        "GOCACHE": str(cache / "go-build"),
        "XDG_CACHE_HOME": str(cache / "xdg"),
        "TMPDIR": str(roots["temp_root"]),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def setup_base(site):
    return getattr(site, "roots", {}).get("setup_root", site.output_root / "setup")


def setup_directory(roots, operation):
    if "setup_root" in roots:
        return Path(roots["setup_root"]) / operation
    return Path(roots["work_root"]) / "operations" / operation


def build_directory(roots, operation):
    if "build_root" in roots:
        return Path(roots["build_root"]) / operation
    return Path(roots["work_root"]) / "builds" / operation


def qa_base(site):
    return getattr(site, "roots", {}).get("test_root", site.output_root)


def qa_directory(roots, identifier):
    if "test_root" in roots:
        kind = identifier.partition("-")[0]
        if kind not in {"round", "pilot", "campaign"} or Path(identifier).name != identifier:
            raise ValueError("invalid QA archive name")
        return Path(roots["test_root"]) / (kind + "s") / identifier
    return Path(roots["work_root"]) / "qualification" / identifier
