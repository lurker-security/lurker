"""Observe Homebrew formula identities without automatic updates or cleanup."""

import json
import os
import subprocess


BREW = "/opt/homebrew/bin/brew"
FORMULAE = {}


def query(argv):
    environment = dict(os.environ, HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_INSTALL_CLEANUP="1",
                       HOMEBREW_NO_ENV_HINTS="1", HOMEBREW_NO_ANALYTICS="1")
    result = subprocess.run(argv, env=environment, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"Homebrew query failed: {result.stderr[-4000:]}")
    return result.stdout


def formula(name):
    info = json.loads(query([BREW, "info", "--json=v2", "--formula", name]))["formulae"]
    if len(info) != 1:
        raise ValueError(f"missing or ambiguous Homebrew formula {name}")
    FORMULAE[name] = info[0]
    return info[0]


def inventory(names):
    """Read the local kegs once, without asking the formula catalog for updates."""
    versions = dict.fromkeys(names)
    for line in query([BREW, "list", "--formula", "--versions"]).splitlines():
        fields = line.split()
        if not fields or fields[0] not in versions:
            continue
        if versions[fields[0]] is not None or len(fields) != 2:
            raise RuntimeError(f"multiple Homebrew kegs or invalid version for {fields[0]}")
        versions[fields[0]] = fields[1]
    return versions


def installed(name):
    return inventory([name])[name]


def candidate(name):
    info = FORMULAE.get(name) or formula(name)
    version = info["versions"]["stable"]
    if info["revision"]:
        version += "_" + str(info["revision"])
    return version


def repository_state():
    return {"configuration": query([BREW, "config"]), "formulae": dict(FORMULAE)}
