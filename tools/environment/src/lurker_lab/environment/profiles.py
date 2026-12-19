"""Load executable setup data from the installed tool package."""

import hashlib
from importlib.resources import files
import json
import re

from lurker_lab.common.inventory import HOST_IDS


def load_profile(host_id):
    if host_id not in HOST_IDS:
        raise ValueError(f"unknown host profile {host_id}")
    raw = files("lurker_lab.environment").joinpath("profiles", host_id + ".json").read_bytes()
    profile = json.loads(raw)
    if profile["schema"] != 1 or profile["id"] != host_id:
        raise ValueError("invalid setup profile identity")
    for name in profile["bootstrap"] + profile["packages"] + profile.get("optional_packages", []):
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_+./:@%-]*", name):
            raise ValueError("invalid profile package name")
    # Git and Python start the worker. Check support packages in the native inventory.
    profile["packages"] = list(dict.fromkeys(profile["packages"] + profile["bootstrap"][2:]))
    minimums = profile.get("package_minimums", {})
    if (not isinstance(minimums, dict) or not minimums.keys() <= set(profile["packages"])
            or any(not isinstance(v, str) or not re.fullmatch(r"[0-9]+(?:[.][0-9]+)*", v) for v in minimums.values())):
        raise ValueError("invalid profile package minimum")
    profile["sha256"] = hashlib.sha256(raw).hexdigest()
    return profile


def select_tools(profile, configured):
    selected = profile.get("tools", {}) | configured
    if profile.get("id") == "openbsd" and "openssl" not in configured:
        from .openbsd import openssl_path
        selected["openssl"] = openssl_path(selected["openssl"])
    return selected


def bsd_python(host_id):
    """The native pkg and pkgsrc package python3X installs python3.X."""
    prefix = {"freebsd": "/usr/local/bin", "netbsd": "/usr/pkg/bin"}[host_id]
    package = load_profile(host_id)["bootstrap"][1]
    match = re.fullmatch(r"python3([0-9]+)", package)
    if not match:
        raise ValueError(f"Invalid native Python package for {host_id}")
    return f"{prefix}/python3.{match[1]}"


def for_python(profile, version):
    """The FreeBSD and DragonFly SQLite binding must match the selected Python."""
    if profile["manager"] != "pkg" or not version:
        return profile
    if version[0] != 3 or type(version[1]) is not int or version[1] < 11:
        raise ValueError("Select Python 3.11 or later for native pkg bindings.")
    name = f"py3{version[1]}-sqlite3"
    return profile | {"packages": [name if re.fullmatch(r"py3[0-9]+-sqlite3", item) else item
                                   for item in profile["packages"]]}
