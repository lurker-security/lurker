"""Transactional, comment-preserving edits to the operator's Build site."""

import fcntl
import os
import tomllib
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from ..common.console import LABELS
from ..common.inventory import HOST_IDS, Host, Site, load_site, parse_site
from ..common.records import atomic_bytes

DEFAULT_REMOTE = "/srv/build/lurker/workspace"
TARGETS = [
    {
        "id": name,
        "label": LABELS.get(name, name.title()),
        "output_root": "/opt" + DEFAULT_REMOTE if name == "macos" else DEFAULT_REMOTE,
    }
    for name in HOST_IDS
]


def initial_site():
    """A missing file is an empty inventory, never a list of live example aliases."""
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    return {
        "output_root": str(state.absolute() / "lurker-build"),
        "parallel_hosts": 11,
        "keep_builds": 5,
        "defaults": {"build_jobs": 2},
        "hosts": {},
    }


def inventory(path: Path) -> Site:
    if not path.exists() and not path.is_symlink():
        return parse_site(path.absolute(), initial_site())
    return load_site(path)


def describe(host: Host):
    return {
        "id": host.id,
        "ssh": host.ssh,
        "port": host.port,
        "build_jobs": host.build_jobs,
        "output_root": str(PurePosixPath(host.roots["build_root"]).parent),
    }


@contextmanager
def site_lock(path):
    """Lock the containing directory across atomic replacements, without a lock file."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def edit(path, action, name, fields, *, expected=None, check=None):
    """Change a single target. Keep other hosts, comments and tool overrides intact."""
    try:
        import tomlkit
    except ImportError as error:
        raise ValueError(
            "Install the Build dependencies with uv sync --project tools/lurker-build"
        ) from error
    if name not in HOST_IDS or action not in ("add", "edit", "remove"):
        raise ValueError("Invalid host or action")
    if not isinstance(fields, dict) or fields.keys() - {"ssh", "port", "output_root", "build_jobs"}:
        raise ValueError("Unexpected SSH host fields")
    with site_lock(path):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("Edit a regular site file directly")
        site = inventory(path)
        if expected is not None and expected != site.sha256:
            raise ValueError("The inventory changed. Refresh and try again.")
        if check:
            check(site, name)
        if action == "add" and name in site.hosts:
            raise ValueError(f"{name} is already configured")
        if action != "add" and name not in site.hosts:
            raise ValueError(f"{name} is not configured")
        source = path.read_text(encoding="utf-8") if path.exists() else tomlkit.dumps(initial_site())
        document = tomlkit.parse(source)
        hosts = document["hosts"]
        if action == "remove":
            del hosts[name]
            if not hosts:
                document["hosts"] = tomlkit.table()
        else:
            if action == "add":
                default = next(target for target in TARGETS if target["id"] == name)
                hosts[name] = {
                    "output_root": document.get("defaults", {}).get("output_root", default["output_root"])
                }
            for key, value in fields.items():
                if key == "port" and value is None:
                    hosts[name].pop("port", None)
                elif isinstance(value, (int, str)) and not isinstance(value, bool):
                    hosts[name][key] = value
                else:
                    raise ValueError(f"Invalid host {key}")
        updated = tomlkit.dumps(document)
        result = parse_site(path.absolute(), tomllib.loads(updated))
        atomic_bytes(path, updated.encode())
        return result
