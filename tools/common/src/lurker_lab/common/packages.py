"""File-only handoff between native builders and installed-product tests."""

import hashlib
import os
from pathlib import Path
import re
import stat

from .inventory import HOST_IDS
from .records import atomic_json, read_json, sha256_file
from lurker_lab.common.transport.ssh import NATIVE_IDENTITIES


SUFFIX = {
    "archlinux": ".pkg.tar.zst", "debian": ".deb", "ubuntu": ".deb",
    "fedora": ".rpm", "opensuse": ".rpm", "gentoo": ".gentoo.tar.gz",
    "freebsd": ".pkg", "netbsd": ".tgz", "openbsd": ".tgz",
    "dragonflybsd": ".pkg", "macos": ".dmg",
}
FIELDS = {"path", "os", "distribution", "arch", "version", "bytes", "sha256", "product_commit"}


def target(host):
    system, arch, distribution = NATIVE_IDENTITIES[host]
    return {"os": system, "arch": arch, "distribution": distribution}


def validate_manifest(value, *, frozen=False):
    if (not isinstance(value, dict) or value.keys() != {"schema", "packages"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or not isinstance(value["packages"], dict)):
        raise ValueError("invalid package manifest schema")
    for host, item in value["packages"].items():
        if host not in HOST_IDS or not isinstance(item, dict) or item.keys() != FIELDS:
            raise ValueError(f"invalid package manifest entry for {host}")
        for name in ("path", "os", "arch", "version", "sha256", "distribution", "product_commit"):
            field = item[name]
            if frozen and name == "version" and field is None:
                continue
            if name in ("distribution", "product_commit") and field is None:
                continue
            if not isinstance(field, str) or not field.strip() or not field.isprintable():
                raise ValueError(f"{host}: invalid {name}")
        parts = item["path"].split("/")
        if (len(parts) != 2 or parts[0] != host or parts[1] in ("", ".", "..")
                or chr(92) in parts[1]):
            raise ValueError(f"{host}: invalid relative package path")
        commit = item["product_commit"]
        if commit is not None and not re.fullmatch("[0-9a-f]{40}([0-9a-f]{24})?", commit):
            raise ValueError(f"{host}: invalid product commit")
        if (type(item["bytes"]) is not int or item["bytes"] <= 0
                or not re.fullmatch("[0-9a-f]{64}", item["sha256"])):
            raise ValueError(f"{host}: invalid package length or SHA-256")
    return value["packages"]


def release_metadata(plan, packages):
    """A retry collects its own set but leaves reused native files in the original release."""
    return {"build": plan["operation"], "origins": {
        name: plan.get("reused", {}).get(name, plan)["operation"] for name in packages}}


def publish_manifest(root, packages, *, plan=None):
    """Publish only files matching the verified native producer records."""
    value = {"schema": 1, "packages": packages}
    for host, item in validate_manifest(value).items():
        path = Path(root) / item["path"]
        if (not item["product_commit"] or not target(host).items() <= item.items()
                or not path.name.endswith(SUFFIX[host]) or path.parent.is_symlink()
                or not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_nlink != 1
                or path.stat().st_size != item["bytes"] or sha256_file(path) != item["sha256"]):
            raise ValueError(f"{host}: published package differs from verified build")
    if plan is not None:
        value.update(release_metadata(plan, packages))
    atomic_json(Path(root) / "manifest.json", value)


def _freeze(directory, host, assignments, destination):
    expected = None
    if assignments is not None:
        if host not in assignments:
            raise ValueError("package absent from manifest")
        expected = assignments[host]
        if not target(host).items() <= expected.items():
            raise ValueError("incompatible package target")
    fd = os.open(host, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    try:
        if expected:
            name = expected["path"].split("/")[1]
        else:
            names = [n for n in os.listdir(fd) if n.endswith(SUFFIX[host])]
            if len(names) != 1:
                raise ValueError("ambiguous packages" if names else "no package of the target format")
            name = names[0]
        if not name.endswith(SUFFIX[host]) or not name.isprintable() or chr(92) in name:
            raise ValueError("invalid package filename")
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_size:
            raise ValueError("package must be a nonempty regular file without links")
        source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)
    with os.fdopen(source, "rb") as stream:
        path = Path(destination) / host / name
        path.parent.mkdir(mode=0o700)
        digest = hashlib.sha256()
        try:
            with path.open("xb") as output:
                while block := stream.read(1024 * 1024):
                    output.write(block)
                    digest.update(block)
            if os.fstat(source).st_ctime_ns != info.st_ctime_ns or not os.path.samestat(os.fstat(source), info) or path.stat().st_size != info.st_size:
                raise ValueError("package changed while copying")
            record = dict(target(host), path=host + "/" + name, bytes=info.st_size,
                          sha256=digest.hexdigest(), product_commit=None, version=None)
            if expected:
                record.update(product_commit=expected["product_commit"], version=expected["version"])
                if record != expected:
                    raise ValueError("package length or SHA-256 differs from manifest")
            return record
        except (OSError, ValueError):
            path.unlink(missing_ok=True)
            raise


def freeze_packages(root, destination, hosts=HOST_IDS):
    """Freeze into a fresh private directory. Native admission still follows on each host."""
    root = Path(root)
    manifest = root / "manifest.json"
    assignments = None
    if manifest.is_symlink() or manifest.exists():
        if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_nlink != 1:
            raise ValueError("invalid manifest file")
        assignments = validate_manifest(read_json(manifest))
    result = {}
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        Path(destination).mkdir(mode=0o700)
        for host in hosts:
            if host not in HOST_IDS or host in result:
                raise ValueError("invalid package selection")
            try:
                result[host] = _freeze(directory, host, assignments, destination)
            except (OSError, ValueError) as error:
                result[host] = {"problem": str(error)}
    finally:
        os.close(directory)
    return result
