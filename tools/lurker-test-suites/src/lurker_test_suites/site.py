"""Edit private OpenSSH aliases without rewriting comments or platform-specific settings."""

import os
import stat
import tomllib
from dataclasses import replace
from pathlib import Path, PurePosixPath

import tomlkit
from lurker_lab.common.inventory import HOST_IDS, Site, parse_site
from lurker_lab.common.layout import prepare_layout
from lurker_lab.common.records import atomic_bytes, bounded_regular_file, sync_directory
from lurker_lab.common.source import private_directory
from lurker_lab.suites.planning.qualification_scope import PLATFORMS


def initialize(path: Path, output: Path, parallel: int = 11) -> Site:
    """Explicitly create an empty site. Never overwrite a hand-maintained inventory."""
    path = path.absolute()
    if path.is_symlink() or path.exists():
        raise FileExistsError(f"Inventory already exists at {path}.")
    if path.name.endswith(".example"):
        raise ValueError("Choose a private inventory path.")
    data = {"output_root": str(output.resolve()), "parallel_hosts": parallel, "hosts": {}}
    site = parse_site(path, data, package_qa=True, managed=True)
    prepare_layout(site.roots, "test_root")
    if not path.parent.exists():
        private_directory(path.parent)
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(tomlkit.dumps(data).encode())
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)
    return site


def _read(path):
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o022
        or info.st_nlink != 1
    ):
        raise ValueError("Use an owned, regular site file without links or shared write access.")
    return bounded_regular_file(path, 1024 * 1024).decode()


def read_site(path: Path) -> Site:
    path = path.absolute()
    return parse_site(path, tomllib.loads(_read(path)), package_qa=True, managed=True)


def hosts(site: Site) -> list[dict]:
    return [
        {
            "id": name,
            "target": host.id,
            "platform": PLATFORMS[host.id],
            "ssh": host.ssh,
            "output_root": str(PurePosixPath(host.roots["test_root"]).parent),
            "test_in_home": host.test_in_home,
        }
        for name, host in site.hosts.items()
    ]


def round_site(site: Site, names: list[str]) -> Site:
    """Translate operator labels to the stable package and case identities."""
    selected = {}
    for name in names:
        if name not in site.hosts:
            raise ValueError(f"Unknown host {name}.")
        host = site.hosts[name]
        if host.id in selected:
            raise ValueError("A frozen round requires distinct native targets.")
        selected[host.id] = host
    return replace(site, hosts=selected)


def edit_host(site: Site, action: str, name: str, fields: dict) -> Site:
    """Call with the command center lock held. Revalidate the whole edited site."""
    if site.path.name.endswith(".example"):
        raise ValueError("Copy the example to a private site before editing.")
    if action not in {"add", "edit", "remove"} or not isinstance(name, str) or not name:
        raise ValueError("Expected an action and a host ID.")
    if not isinstance(fields, dict) or fields.keys() - {"target", "ssh", "output_root", "test_in_home"}:
        raise ValueError("Unexpected host fields.")
    if action == "add" and name in site.hosts:
        raise ValueError("That host ID is already in use.")
    if action != "add" and name not in site.hosts:
        raise ValueError("Unknown host ID.")
    raw = _read(site.path)
    document = tomlkit.parse(raw)
    entries = document["hosts"]
    if action == "remove":
        if fields:
            raise ValueError("Remove only takes a host ID.")
        del entries[name]
        if not entries:
            document["hosts"] = tomlkit.table()
    else:
        if action == "add":
            if fields.get("target", name) not in HOST_IDS:
                raise ValueError("Select a supported platform.")
            entries[name] = tomlkit.table()
        elif "target" in fields and fields["target"] != site.hosts[name].id:
            raise ValueError("Remove and re-add a host to change its platform.")
        for key, value in fields.items():
            if key == "test_in_home":
                if type(value) is not bool:
                    raise ValueError("Expected a Boolean test_in_home.")
            elif not isinstance(value, str) or len(value) > 512:
                raise ValueError(f"Invalid {key}.")
            if key != "target" or name != value:
                entries[name][key] = value
    candidate = tomlkit.dumps(document)
    updated = parse_site(site.path, tomllib.loads(candidate), package_qa=True, managed=True)
    if _read(site.path) != raw or read_site(site.path).sha256 != site.sha256:
        raise ValueError("Site changed during editing. Refresh before saving.")
    atomic_bytes(site.path, candidate.encode())
    return updated
