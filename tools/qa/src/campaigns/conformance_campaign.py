"""Installed SQLite WAL persistence campaign."""

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for


SQLITE_BACKEND = {**dict.fromkeys(LINUX, "gocryptfs"), "freebsd": "geli", "openbsd": "softraid",
                   "netbsd": "cgd", "dragonflybsd": "luks1"}
PROFILE_STEPS = ("create", "no-overwrite", "unlock", "application-io", "duplicate",
                 "aliased-duplicate", "busy", "close", "wrong-password", "reopen", "persistence",
                 "reclose")


def conformance_recipe(host, campaign):
    if campaign == "sqlite" and host in SQLITE_BACKEND:
        identifier, backend = "C05", SQLITE_BACKEND[host]
        steps = PROFILE_STEPS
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


def proof_matches(report, recipe, commit, cli_sha):
    if (report.get("schema") != 1 or report.get("backend") != recipe["parameters"]["backend"]
            or report.get("source_commit") != commit or report.get("binary_sha256") != cli_sha):
        raise ValueError("campaign is not bound to the selected release")
    return any(check.get("name") == "sqlite-full-wal" and check.get("status") == "passed"
               for step in report["cases"] if step["name"] == "application-io"
               for check in step.get("io_checks", ()))
