"""Observe Homebrew formula identities without automatic updates or cleanup."""

import json
import os
import subprocess


BREW = "/opt/homebrew/bin/brew"
FORMULAE = {}


def query(argv):
    environment = dict(os.environ, HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_INSTALL_CLEANUP="1",
                       HOMEBREW_NO_ENV_HINTS="1")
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


def installed(name):
    versions = {entry["version"] for entry in formula(name)["installed"]}
    if len(versions) > 1:
        raise RuntimeError(f"multiple Homebrew kegs installed for {name}")
    return versions.pop() if versions else None


def candidate(name):
    info = FORMULAE.get(name) or formula(name)
    version = info["versions"]["stable"]
    if info["revision"]:
        version += "_" + str(info["revision"])
    return version


def repository_state():
    return {"configuration": query([BREW, "config"]), "formulae": dict(FORMULAE)}
