"""File-only handoff between native builders and installed-product tests."""

from pathlib import Path
import re
import stat

from .inventory import HOST_IDS
from .records import atomic_json, read_json, sha256_file
from lurker_build.common.transport.ssh import NATIVE_IDENTITIES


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
        verify_package(root, host, item)
    if plan is not None:
        value.update(release_metadata(plan, packages))
    atomic_json(Path(root) / "manifest.json", value)


def verify_package(root, host, item):
    path = Path(root) / item["path"]
    if (Path(root).is_symlink() or not item["product_commit"] or not target(host).items() <= item.items()
            or not path.name.endswith(SUFFIX[host]) or path.parent.is_symlink()
            or not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_nlink != 1
            or path.stat().st_size != item["bytes"] or sha256_file(path) != item["sha256"]):
        raise ValueError(f"{host}: published package differs from verified build")


def release_path(parent, build):
    if not isinstance(build, str) or not re.fullmatch(r"build-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}", build):
        raise ValueError("expected a Build operation ID")
    root = Path(parent) / build
    if root.parent.is_symlink() or root.is_symlink():
        raise ValueError("linked release directory")
    return root


def read_release(root, hosts):
    """Select only a final Build publication. Checkpoints omit the release identity."""
    path = root / "manifest.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing Build manifest for {root.name}")
    data = read_json(path)
    if not isinstance(data, dict) or data.pop("build", None) != root.name:
        raise ValueError("missing or mismatched Build ID")
    origins = data.pop("origins", None)
    packages = validate_manifest(data)
    if not isinstance(origins, dict) or origins.keys() != packages.keys():
        raise ValueError("missing package origins")
    assignments = {}
    for name in hosts:
        if name not in packages:
            assignments[name] = {"problem": "package absent from Build manifest"}
            continue
        release_path(root.parent, origins[name])
        try:
            verify_package(root, name, packages[name])
            assignments[name] = packages[name]
        except (ValueError, OSError) as error:
            assignments[name] = {"problem": str(error)}
    return assignments, {name: origins[name] for name in hosts if name in origins}
