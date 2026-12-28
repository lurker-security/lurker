"""Combine release requirements with the package list used by Ansible."""

import hashlib
import json
import re
from importlib.resources import files

from lurker_env.common.assets import read_test_modules
from lurker_env.common.inventory import HOST_IDS, default_site_path
from lurker_env.common.records import json_bytes


def target_profile(host_id):
    if host_id not in HOST_IDS:
        raise ValueError(f"unknown host profile {host_id}")
    data = files("lurker_env.environment").joinpath("profiles", host_id + ".json").read_bytes()
    profile = json.loads(data)
    if profile["schema"] != 1 or profile["id"] != host_id:
        raise ValueError("invalid setup profile identity")
    return profile


def group_vars(host_id, conf=None):
    if host_id not in HOST_IDS:
        raise ValueError(f"unknown host profile {host_id}")
    relative = "group_vars/" + host_id + ".yml"
    if conf and (conf / "group_vars").is_dir():
        return conf / relative
    return default_site_path().parent / relative


def load_profile(host_id, conf=None):
    # Only the coordinator needs PyYAML. Workers receive the resolved profile.
    import yaml

    profile = target_profile(host_id)
    path = group_vars(host_id, conf)
    try:
        groups = yaml.safe_load(path.read_bytes())
    except yaml.YAMLError as error:
        raise ValueError(f"invalid Ansible package list {path}: {error}") from error
    manager = groups["package_manager"]
    native = groups["brew_packages" if manager == "brew" else "os_packages"]
    profile.update(manager=manager, packages=native["argo"] + native["additional"],
                   desktop_tests=read_test_modules()["desktop"],
                   rust="rustup" if "rustup_packages" in groups else "system")
    if profile["desktop_tests"]:
        profile["packages"].extend(groups.get("desktop_test_packages", []))
    if optional := groups.get("optional_packages"):
        profile["optional_packages"] = optional["argo"] + optional["additional"]
    if "portage_use" in groups:
        profile["portage_use"] = groups["portage_use"]
        if profile["desktop_tests"]:
            profile["portage_use"].update(groups["desktop_test_use"])
    for name in profile["packages"] + profile.get("optional_packages", []):
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_+./:@%-]*", name):
            raise ValueError(f"invalid package name in {path}")
    if not profile.get("package_minimums", {}).keys() <= set(profile["packages"]):
        raise ValueError(f"missing package with a release minimum in {path}")
    profile["sha256"] = hashlib.sha256(json_bytes(profile)).hexdigest()
    return profile


def select_tools(profile, configured):
    selected = profile.get("tools", {}) | configured
    if profile.get("id") == "openbsd" and "openssl" not in configured:
        from .openbsd import openssl_path
        selected["openssl"] = openssl_path(selected["openssl"])
    return selected


def bsd_python(host_id):
    """Protected setup helpers run with the system interpreter."""
    return target_profile(host_id)["native_python"]
