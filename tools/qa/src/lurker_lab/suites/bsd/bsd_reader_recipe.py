"""Freeze installed BSD reader imports and OpenBSD create refusals."""

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.planning.qualification_scope import READER_SCOPE


OPENBSD = "openbsd-reader-import"
FREEBSD = "freebsd-reader-import"
READER_TOOLS = {"ext4": "/sbin/mount_ext2fs",
                "apfs": "/usr/local/bin/fsapfsmount", "xfs": "/usr/local/bin/fsxfsmount"}


def openbsd_reader_recipe(filesystem, identifier):
    if filesystem not in READER_SCOPE["openbsd"] or identifier not in {"V03", "O05"}:
        raise ValueError("unsupported OpenBSD reader case")
    checks = ["installed-artifact-match", "storage-inventory-readable", "native-reader-open",
              "reader-payload-matches", "reader-write-refused", "reader-closed", "seed-preserved"]
    if identifier == "O05":
        checks.append("reader-create-refused")
    checks += ["reader-command-completed", "installed-source-unchanged", "native-inventory-restored", "cleanup-complete"]
    return {
        "schema": 1, "key": f"openbsd/{identifier}/veracrypt/{filesystem}/inner/file/mixed/cli/passphrase/none/reader",
        "id": identifier, "host": "openbsd", "suite": "storage" if identifier == "V03" else "platform",
        "operation": OPENBSD, "artifact_kind": "installed", "timeout_seconds": 3600,
        "requires": [key_for("openbsd", "B05")], "fixture": "reader-seed", "privilege": "mixed",
        "phase": "exercise", "cleanup": "release-owned-storage",
        "parameters": {"reader_seed": filesystem, "try_create": identifier == "O05"},
        "assertions": [assertion(name) for name in checks],
    }


def freebsd_reader_recipe():
    recipe = openbsd_reader_recipe("apfs", "V03")
    recipe.update(key="freebsd/V03/veracrypt/apfs/inner/file/mixed/cli/passphrase/none/reader",
                  host="freebsd", operation=FREEBSD, requires=[key_for("freebsd", "B05")])
    return recipe
