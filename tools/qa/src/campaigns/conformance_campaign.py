"""Installed browser persistence and OpenBSD RAID1C descriptor campaigns."""

import re

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for


FIREFOX_BACKEND = {**dict.fromkeys(LINUX, "gocryptfs"), "freebsd": "geli", "openbsd": "raid1c",
                   "netbsd": "cgd", "dragonflybsd": "luks1"}
DESCRIPTOR = "raid1c-descriptor"
DESCRIPTOR_STEPS = ("quiet-native-window", "create-two-members-and-descriptor", "auto-descriptor-mount",
                    "file-fsync-atomic-sqlite-wal", "normal-close", "descriptor-recovery-with-explicit-membership",
                    "auto-reopen", "auto-reopen-persistence", "auto-reclose", "normal-cli-cleanup")
PROFILE_STEPS = ("create", "no-overwrite", "unlock", "application-io", "firefox-profile-write", "duplicate",
                 "aliased-duplicate", "busy", "close", "wrong-password", "reopen", "persistence",
                 "firefox-profile-read", "reclose")
MIRROR_PROFILE = ("quiet-native-window", "synthetic-sudo-create", "published-uid-gid-and-0600",
                  "root-mount-user-filesystem", "normal-user-write-fsync-and-wal", "firefox-profile-write",
                  "normal-close", "root-reopen-existing-ownership", "normal-user-read-reopened-wal",
                  "firefox-profile-read", "normal-reclose",
                  "primary-survives-user-writes-secondary-return-offline", "normal-cli-cleanup")


def conformance_recipe(host, campaign):
    if campaign == DESCRIPTOR and host == "openbsd":
        identifier, backend, steps = "C04", "raid1c", DESCRIPTOR_STEPS
    elif campaign == "firefox" and host in FIREFOX_BACKEND:
        identifier, backend = "C05", FIREFOX_BACKEND[host]
        steps = MIRROR_PROFILE if host == "openbsd" else PROFILE_STEPS
    else:
        raise ValueError("unsupported conformance campaign")
    privilege = "login-user" if host in LINUX else "mixed"
    source = "directory" if host in LINUX else "file"
    key = f"{host}/{identifier}/{backend}/none/none/{source}/{privilege}/cli/passphrase/none/{campaign}"
    return {"schema": 1, "id": identifier, "key": key, "host": host, "operation": campaign, "suite": "storage",
            "artifact_kind": "installed", "timeout_seconds": 5400, "requires": [key_for(host, "B05")],
            "fixture": source, "privilege": privilege, "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"backend": backend, "steps": list(steps)},
            "assertions": [assertion(name) for name in ("installed-artifact-match", "storage-inventory-readable",
                *steps, "campaign-evidence", "installed-source-unchanged", "native-inventory-restored", "cleanup-complete")]}


def proof_matches(report, recipe, commit, cli_sha, uid, browser_sha=None):
    if (report.get("schema") != 1 or report.get("backend") != recipe["parameters"]["backend"]
            or report.get("source_commit") != commit or report.get("binary_sha256") != cli_sha):
        raise ValueError("campaign is not bound to the selected release")
    if recipe["operation"] == DESCRIPTOR:
        saved = report.get("original_sha256")
        return bool(re.fullmatch("[0-9a-f]{64}", saved or "")
                    and saved == report.get("explicit_sha256") == report.get("auto_sha256")
                    and re.fullmatch("[0-9a-f]{64}", report.get("restored_descriptor_sha256", "")))
    profile = report.get("firefox", {})
    return bool(browser_sha and profile.get("sha256") == browser_sha and profile.get("uid") == uid
                and re.fullmatch("[0-9a-f]{64}", profile.get("write_sha256", ""))
                and profile["write_sha256"] == profile.get("read_sha256"))
