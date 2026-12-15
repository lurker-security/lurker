"""One installed vault on an assigned disposable power-loss target."""

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for

BACKENDS = {**dict.fromkeys(LINUX, "gocryptfs"), "freebsd": "geli", "netbsd": "cgd",
            "dragonflybsd": "luks1", "openbsd": "softraid"}


def power_recipe(host):
    if host not in BACKENDS:
        raise ValueError("external power campaign unavailable on this host")
    backend = BACKENDS[host]
    source, privilege = ("directory", "login-user") if host in LINUX else ("file", "mixed")
    key = f"{host}/C06/{backend}/none/none/{source}/{privilege}/cli/passphrase/none/power-loss"
    return {"schema": 1, "key": key, "id": "C06", "host": host, "suite": "storage",
            "operation": "power-loss", "artifact_kind": "installed", "timeout_seconds": 5400,
            "requires": [key_for(host, "B05")], "fixture": source, "privilege": privilege,
            "phase": "exercise", "cleanup": "release-owned-storage", "parameters": {"backend": backend},
            "assertions": [assertion(name) for name in (
                "installed-artifact-match", "create-vault", "mount-vault", "durable-acknowledgement",
                "external-power-cut", "reboot-installed-artifact-match", "normal-reopen",
                "durable-file", "sqlite-integrity-and-rows", "normal-close", "installed-source-unchanged")]}


def power_key(host, key):
    return host in BACKENDS and key == power_recipe(host)["key"]
