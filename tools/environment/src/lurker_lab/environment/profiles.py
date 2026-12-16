"""Load executable setup data from the installed tool package."""

import hashlib
from importlib.resources import files
import json
import os
from pathlib import Path, PurePosixPath
import re

from lurker_lab.common.inventory import HOST_IDS


def load_profile(host_id):
    if host_id not in HOST_IDS:
        raise ValueError(f"unknown host profile {host_id}")
    raw = files("lurker_lab.environment").joinpath("profiles", host_id + ".json").read_bytes()
    profile = json.loads(raw)
    if profile["schema"] != 1 or profile["id"] != host_id:
        raise ValueError("invalid setup profile identity")
    for name in profile["bootstrap"] + profile["packages"]:
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_+./:@%-]*", name):
            raise ValueError("invalid profile package name")
    # Git and Python start the worker. Check support packages in the native inventory.
    profile["packages"] = list(dict.fromkeys(profile["packages"] + profile["bootstrap"][2:]))
    pins = profile.get("package_pins", {})
    if (not isinstance(pins, dict) or not pins.keys() <= set(profile["packages"])
            or any(not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_+.:,%~-]*", value)
                   for value in pins.values())):
        raise ValueError("invalid profile package version pin")
    minimums = profile.get("package_minimums", {})
    if (not isinstance(minimums, dict) or not minimums.keys() <= set(profile["packages"]) - pins.keys()
            or any(not isinstance(v, str) or not re.fullmatch(r"[0-9]+(?:[.][0-9]+)*", v) for v in minimums.values())):
        raise ValueError("invalid profile package minimum")
    tool_candidates(profile)
    profile["sha256"] = hashlib.sha256(raw).hexdigest()
    return profile


def tool_candidates(profile):
    options = profile.get('tool_candidates', {})
    if not isinstance(options, dict) or not options.keys() <= profile.get('tools', {}).keys():
        raise ValueError('invalid profile tool candidates')
    for candidates in options.values():
        if not isinstance(candidates, list) or not candidates:
            raise ValueError('empty profile tool candidates')
        if any(not isinstance(path, str) or not path.startswith('/') or '..' in PurePosixPath(path).parts
               or not re.fullmatch(r'/[a-zA-Z0-9_+./-]+', path) for path in candidates):
            raise ValueError('invalid profile tool candidate path')
        if len(set(candidates)) != len(candidates):
            raise ValueError('duplicate profile tool candidates')
    return options


def select_tools(profile, configured):
    selected = dict(profile.get('tools', {}))
    for name, candidates in tool_candidates(profile).items():
        if name not in configured:
            for path in candidates:
                if Path(path).is_file() and os.access(path, os.X_OK):
                    selected[name] = path
                    break
    return selected | configured


def check_release(profile, identity):
    release = identity.distribution_release if identity.system == "Linux" else identity.release
    if not re.fullmatch(profile["release_pattern"], release):
        raise ValueError(f"{identity.host_id}: release {release} has no qualified setup profile")


def check_setup_release(profile, identity):
    """The NetBSD FUSE recipe builds against the NetBSD 11 userland ABI."""
    if profile["id"] == "netbsd" and identity.release.split(".")[0] != "11":
        raise ValueError("The NetBSD FUSE prerequisite requires NetBSD 11.")


def for_python(profile, version):
    """The FreeBSD and DragonFly SQLite binding must match the selected Python."""
    if profile["manager"] != "pkg" or not version:
        return profile
    if version[0] != 3 or type(version[1]) is not int or version[1] < 11:
        raise ValueError("Select Python 3.11 or later for native pkg bindings.")
    name = f"py3{version[1]}-sqlite3"
    return profile | {"packages": [name if re.fullmatch(r"py3[0-9]+-sqlite3", item) else item
                                   for item in profile["packages"]]}
