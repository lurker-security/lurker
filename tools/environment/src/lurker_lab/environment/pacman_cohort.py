"""Validate complete native Arch package cohorts and their frozen upgrade plan."""

import hashlib
import re


def package_list(text):
    packages = {}
    for line in text.splitlines():
        fields = line.split()
        if (len(fields) != 2 or not re.fullmatch(r"[a-zA-Z0-9@_+][a-zA-Z0-9@_.+:-]*", fields[0])
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+:%~-]*", fields[1]) or fields[0] in packages):
            raise ValueError("native pacman package inventory is malformed or duplicated")
        packages[fields[0]] = fields[1]
    return packages


def verify(before, planned, after):
    if not before or not after:
        raise ValueError("native pacman cohort inventory is empty")
    wrong = {name for name, version in planned.items() if after.get(name) != version}
    unexpected = {name for name in before.keys() | after.keys()
                  if before.get(name) != after.get(name) and name not in planned}
    if wrong or unexpected:
        raise ValueError("native pacman cohort differs from the frozen plan: " + repr(sorted(wrong | unexpected)))
    return {"before": before, "planned": planned, "accepted": after}


def bootstrap_log(data):
    lines = data.decode().splitlines()
    sections = {}
    preceding = -1
    for name in ("BEFORE", "PLAN", "AFTER"):
        first, last = "LURKER_LAB_PACMAN_" + name, "LURKER_LAB_PACMAN_END_" + name
        if (lines.count(first) != 1 or lines.count(last) != 1 or lines.index(first) >= lines.index(last)
                or lines.index(first) <= preceding):
            raise ValueError("native pacman bootstrap log has incomplete cohort boundaries")
        sections[name] = package_list("\n".join(lines[lines.index(first) + 1:lines.index(last)]))
        preceding = lines.index(last)
    return verify(sections["BEFORE"], sections["PLAN"], sections["AFTER"]) | {"log_sha256": hashlib.sha256(data).hexdigest()}
