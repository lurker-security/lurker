"""S08 installed credential generation and existing keyfile preservation."""

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import assertion, key_for


def credential_smoke_recipe(host):
    if host not in HOST_IDS:
        raise ValueError("unknown credential generation host")
    assertions = [assertion("installed-artifact-match"), assertion("keyfile-create-terminal-protocol"),
                  assertion("keyfile-create-exit", 0), assertion("keyfile-private-32-bytes"),
                  assertion("passphrase-terminal-protocol"), assertion("passphrase-exit", 0),
                  assertion("passphrase-format"), assertion("keyfile-repeat-terminal-protocol"),
                  assertion("keyfile-repeat-exit", {"min": 1, "max": 255}, "integer-range"),
                  assertion("keyfile-original-preserved"), assertion("installed-source-unchanged"),
                  assertion("cleanup-complete")]
    return {"schema": 1, "key": key_for(host, "S08"), "id": "S08", "host": host, "suite": "smoke",
            "operation": "credential-smoke", "artifact_kind": "installed", "timeout_seconds": 600,
            "requires": [key_for(host, "B05")], "fixture": "installed", "privilege": "login-user",
            "phase": "exercise", "cleanup": "private-files-removed", "parameters": {},
            "assertions": assertions}
