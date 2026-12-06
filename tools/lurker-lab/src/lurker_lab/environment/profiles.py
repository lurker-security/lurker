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
    for name in profile["bootstrap"] + profile["packages"]:
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_+./:@%-]*", name):
            raise ValueError("invalid profile package name")
    pins = profile.get("package_pins", {})
    if (not isinstance(pins, dict) or not pins.keys() <= set(profile["packages"])
            or any(not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_+.:,%~-]*", value)
                   for value in pins.values())):
        raise ValueError("invalid profile package version pin")
    profile["sha256"] = hashlib.sha256(raw).hexdigest()
    return profile


def check_release(profile, identity):
    release = identity.distribution_release if identity.system == "Linux" else identity.release
    if not re.fullmatch(profile["release_pattern"], release):
        raise ValueError(f"{identity.host_id}: release {release} has no qualified setup profile")
